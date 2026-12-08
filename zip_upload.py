"""Bounded ZIP decoding directly into database file records, never OS extraction."""
import io
import stat
import zipfile


def unpack(data):
    if len(data)>1024*1024:raise ValueError('ZIP upload exceeds 1 MiB')
    files=[];directories=[];seen=set();total=0
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        members=archive.infolist()
        if len(members)>128:raise ValueError('ZIP contains more than 128 entries')
        for member in members:
            name=member.filename.rstrip('/')
            if not name:continue
            if '\0' in member.orig_filename:raise ValueError('ZIP contains an unsafe path')
            if ('\\' in name or '\0' in name or ':' in name or name.startswith('/') or any(p in ('','.','..') for p in name.split('/'))):raise ValueError('ZIP contains an unsafe path')
            if name in seen:raise ValueError('ZIP contains duplicate paths')
            seen.add(name)
            mode=member.external_attr>>16;kind=stat.S_IFMT(mode)
            if kind not in (0,stat.S_IFREG,stat.S_IFDIR):raise ValueError('ZIP links and special files are unsupported')
            if member.flag_bits&1:raise ValueError('Encrypted ZIP files are unsupported')
            if member.compress_type not in (zipfile.ZIP_STORED,zipfile.ZIP_DEFLATED):raise ValueError('Use a stored or deflated ZIP archive')
            if member.is_dir():directories.append(name);continue
            if member.file_size>512*1024:raise ValueError('ZIP file exceeds 512 KiB')
            with archive.open(member) as stream:content=stream.read(512*1024+1)
            total+=len(content)
            if len(content)>512*1024 or total>1024*1024 or len(files)>=64:raise ValueError('ZIP exceeds 64 files or 1 MiB extracted data')
            files.append((name,content))
    file_names={name for name,_ in files}
    for name in seen:
        pieces=name.split('/')
        if any('/'.join(pieces[:index]) in file_names for index in range(1,len(pieces))):raise ValueError('ZIP file conflicts with a directory')
    return directories,files


def preflight(fs,root,directories,files):
    import posixpath
    root=fs.normalize(str(root));required={root};targets=set()
    for name in directories:
        directory=fs.normalize(root+'/'+name)
        while directory!='/':required.add(directory);directory=posixpath.dirname(directory)
    for name,_ in files:
        target=fs.normalize(root+'/'+name);targets.add(target)
        parent=posixpath.dirname(target)
        while parent!='/':required.add(parent);parent=posixpath.dirname(parent)
    if required&targets:raise ValueError('Archive file conflicts with a directory')
    if len(required)>256:raise ValueError('Archive creates too many directories')
    for directory in required:
        try:
            if fs.entry(directory)['kind']!='directory':raise NotADirectoryError(directory)
        except FileNotFoundError:pass
    for target in targets:
        try:
            if fs.entry(target)['kind']!='file':raise IsADirectoryError(target)
        except FileNotFoundError:pass
