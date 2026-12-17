# 泰和K包账号服务。账号和积分写在 data/users.json，用同一个网址打开就是同一个号。
import hashlib
import json
import os
import secrets
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

ROOT = os.path.dirname(os.path.abspath(__file__))
DATA_PATH = os.path.join(ROOT, 'data', 'users.json')
HOST = '0.0.0.0'
PORT = 18770

store_lock = threading.Lock()
sessions = {}
users = {}


def load_users():
    global users
    if not os.path.exists(DATA_PATH):
        users = {}
        return
    with open(DATA_PATH, 'r', encoding='utf-8') as fh:
        users = json.load(fh)


def save_users():
    os.makedirs(os.path.dirname(DATA_PATH), exist_ok=True)
    tmp = DATA_PATH + '.tmp'
    with open(tmp, 'w', encoding='utf-8') as fh:
        json.dump(users, fh, ensure_ascii=False, indent=2)
    os.replace(tmp, DATA_PATH)


def valid_name(name):
    if not isinstance(name, str):
        return False
    name = name.strip()
    if len(name) < 2 or len(name) > 12:
        return False
    return not any(ord(ch) < 32 or ch in '<>&' for ch in name)


def hash_password(password, salt=None):
    if salt is None:
        salt = secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), bytes.fromhex(salt), 120000)
    return salt, digest.hex()


def public_user(name):
    record = users[name]
    return {'name': name, 'points': int(record.get('points', 0))}


def read_json(handler):
    length = int(handler.headers.get('Content-Length', '0') or 0)
    if length < 0 or length > 4096:
        raise ValueError('请求太大')
    raw = handler.rfile.read(length) if length else b'{}'
    data = json.loads(raw.decode('utf-8') or '{}')
    if not isinstance(data, dict):
        raise ValueError('请求格式不对')
    return data


def cookie_token(handler):
    raw = handler.headers.get('Cookie', '')
    for part in raw.split(';'):
        part = part.strip()
        if part.startswith('taihe='):
            return part[6:]
    return ''


def current_name(handler):
    token = cookie_token(handler)
    return sessions.get(token)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        print('[%s] %s' % (self.log_date_time_string(), fmt % args))

    def send_json(self, code, payload, cookie=None, clear_cookie=False):
        body = json.dumps(payload, ensure_ascii=False).encode('utf-8')
        self.send_response(code)
        self.send_header('Content-Type', 'application/json; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        if cookie:
            self.send_header('Set-Cookie', 'taihe=%s; HttpOnly; Path=/; SameSite=Lax; Max-Age=2592000' % cookie)
        if clear_cookie:
            self.send_header('Set-Cookie', 'taihe=; HttpOnly; Path=/; SameSite=Lax; Max-Age=0')
        self.end_headers()
        self.wfile.write(body)

    def send_file(self, path):
        with open(path, 'rb') as fh:
            body = fh.read()
        self.send_response(200)
        self.send_header('Content-Type', 'text/html; charset=utf-8')
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlparse(self.path).path
        if path == '/api/me':
            name = current_name(self)
            if not name or name not in users:
                self.send_json(401, {'error': '还没登录'})
                return
            self.send_json(200, public_user(name))
            return
        if path in ('/', '/cards.html'):
            self.send_file(os.path.join(ROOT, 'cards.html'))
            return
        self.send_json(404, {'error': '没有这个页面'})

    def do_POST(self):
        path = urlparse(self.path).path
        try:
            data = read_json(self)
        except (ValueError, json.JSONDecodeError):
            self.send_json(400, {'error': '请求格式不对'})
            return
        if path == '/api/register':
            self.handle_register(data)
            return
        if path == '/api/login':
            self.handle_login(data)
            return
        if path == '/api/logout':
            token = cookie_token(self)
            with store_lock:
                sessions.pop(token, None)
            self.send_json(200, {'ok': True}, clear_cookie=True)
            return
        if path == '/api/settle':
            self.handle_settle(data)
            return
        self.send_json(404, {'error': '没有这个接口'})

    def handle_register(self, data):
        name = str(data.get('name', '')).strip()
        password = str(data.get('password', ''))
        if not valid_name(name):
            self.send_json(400, {'error': '名字用 2 到 12 个字'})
            return
        if len(password) < 4 or len(password) > 32:
            self.send_json(400, {'error': '密码至少 4 位'})
            return
        with store_lock:
            if name in users:
                self.send_json(400, {'error': '这个名字已经注册过了'})
                return
            salt, digest = hash_password(password)
            users[name] = {'salt': salt, 'hash': digest, 'points': 0, 'lastRound': ''}
            save_users()
            token = secrets.token_hex(24)
            sessions[token] = name
        self.send_json(200, public_user(name), cookie=token)

    def handle_login(self, data):
        name = str(data.get('name', '')).strip()
        password = str(data.get('password', ''))
        with store_lock:
            record = users.get(name)
            if not record:
                self.send_json(400, {'error': '名字或密码不对'})
                return
            _, digest = hash_password(password, record['salt'])
            if digest != record['hash']:
                self.send_json(400, {'error': '名字或密码不对'})
                return
            token = secrets.token_hex(24)
            sessions[token] = name
        self.send_json(200, public_user(name), cookie=token)

    def handle_settle(self, data):
        name = current_name(self)
        if not name or name not in users:
            self.send_json(401, {'error': '还没登录'})
            return
        try:
            delta = int(data.get('delta', 0))
        except (TypeError, ValueError):
            self.send_json(400, {'error': '分数不对'})
            return
        if abs(delta) > 10000:
            self.send_json(400, {'error': '分数超出范围'})
            return
        round_key = str(data.get('roundKey', ''))[:80]
        with store_lock:
            record = users[name]
            if round_key and record.get('lastRound') == round_key:
                self.send_json(200, public_user(name))
                return
            record['points'] = int(record.get('points', 0)) + delta
            if round_key:
                record['lastRound'] = round_key
            save_users()
            payload = public_user(name)
        self.send_json(200, payload)


def lan_ips():
    found = []
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ip = info[4][0]
            if not ip.startswith('127.') and ip not in found:
                found.append(ip)
    except OSError:
        pass
    return found


def main():
    load_users()
    httpd = ThreadingHTTPServer((HOST, PORT), Handler)
    print('泰和K包服务已开', flush=True)
    print('本机打开 http://127.0.0.1:%d/cards.html' % PORT, flush=True)
    for ip in lan_ips():
        print('手机、微信、企业微信同一网络打开 http://%s:%d/cards.html' % (ip, PORT), flush=True)
    httpd.serve_forever()


if __name__ == '__main__':
    main()
