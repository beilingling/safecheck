"""Run the app locally on http://127.0.0.1:8000; never binds to the public network."""
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from functools import partial
from pathlib import Path
from api.analyze import handler
class Local(SimpleHTTPRequestHandler):
    def do_POST(self):
        if self.path == '/api/analyze':
            return handler.do_POST(self)
        self.send_error(404)
    respond = handler.respond
    def log_message(self,*args):
        pass
if __name__ == '__main__':
    directory=Path(__file__).resolve().parent/'public'
    server=ThreadingHTTPServer(('127.0.0.1',8000),partial(Local,directory=str(directory)))
    print('SafeCheck: http://127.0.0.1:8000',flush=True)
    server.serve_forever()
