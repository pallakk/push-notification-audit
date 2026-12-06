"""Thread-safe local JSONL event writer."""
import json
import threading
from datetime import datetime, timezone

def utc():
    return datetime.now(timezone.utc).isoformat()

class Events:
    def __init__(self, path, run_id, package):
        self.file = path.open('a', encoding='utf-8')
        self.run_id = run_id
        self.package = package
        self.lock = threading.Lock()
        self.closed = False

    def emit(self, event, **fields):
        with self.lock:
            if self.closed:
                return
            record = {'timestamp': utc(), 'run_id': self.run_id, 'package': self.package,
                      'event': event, **fields}
            self.file.write(json.dumps(record, ensure_ascii=False) + '\n')
            self.file.flush()

    def close(self):
        with self.lock:
            self.closed = True
            self.file.close()


def read_events(path):
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding='utf-8').splitlines() if line.strip()]
