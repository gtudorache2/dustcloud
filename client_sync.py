"""Coalesced, bounded background synchronization for the local client dashboard."""
import threading


class BackgroundSync:
    def __init__(self, slots=4):
        self.lock=threading.Lock();self.active=set();self.slots=threading.BoundedSemaphore(slots)

    def request(self, packets):
        for peer in tuple(packets.config.get('peers',[])):
            self._request_peer(packets,peer)

    def _request_peer(self,packets,peer):
        identity=(str(packets.directory.resolve()),peer)
        with self.lock:
            if identity in self.active or not self.slots.acquire(blocking=False):return
            self.active.add(identity)
        def run():
            try:
                from peer_transport import sync
                try:sync(packets.directory,[peer])
                except (OSError,ValueError):pass
            finally:
                with self.lock:self.active.remove(identity)
                self.slots.release()
        thread=threading.Thread(target=run,name='client-sync',daemon=True)
        try:thread.start()
        except BaseException:
            with self.lock:self.active.remove(identity)
            self.slots.release();raise
