"""Validate CSV/JSON table files before publishing one database event."""
import csv
import io
import json


def parse(content,kind):
    if not isinstance(content,str) or len(content.encode('utf-8'))>1024*1024:
        raise ValueError('Import files must be UTF-8 text up to 1 MiB')
    content=content.lstrip('\ufeff')
    if kind=='csv':
        reader=csv.reader(io.StringIO(content,newline=''))
        names=next(reader,[])
        if not names or any(not name.strip() for name in names) or len(set(names))!=len(names):
            raise ValueError('CSV needs unique, nonempty column headers')
        rows=[]
        for row in reader:
            if not row:continue
            if len(row)!=len(names):raise ValueError('CSV rows must match the header columns')
            rows.append(dict(zip(names,row)))
    elif kind=='json':
        def reject(value):raise ValueError('JSON numbers must be finite')
        rows=json.loads(content,parse_constant=reject)
    else:raise ValueError('Choose a CSV or JSON file')
    if isinstance(rows,list):rows={str(i+1):row for i,row in enumerate(rows)}
    if not isinstance(rows,dict) or not rows or len(rows)>10000:
        raise ValueError('Import a JSON array or object, or CSV, with 1–10000 rows')
    if any(not isinstance(key,str) or not key or len(key)>4096 for key in rows):
        raise ValueError('Invalid row key')
    if len(json.dumps(rows,ensure_ascii=False).encode())>1024*1024:raise ValueError('Parsed table exceeds 1 MiB')
    return rows
