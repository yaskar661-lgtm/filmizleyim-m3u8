import base64
import hashlib
import json
import re
import threading
import time
from urllib.parse import urljoin

from bs4 import BeautifulSoup
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad
from flask import Flask, jsonify, redirect, request
import requests

app = Flask(__name__)

BASE_URL = "https://filmizleyim.com/"
CACHE_TTL_SECONDS = 20 * 60  # 20 dakika

HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Linux; Android 13) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/124.0.0.0 Mobile Safari/537.36"
    ),
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "tr-TR,tr;q=0.9,en-US;q=0.8,en;q=0.7",
}


class VideoCache:
    def __init__(self, ttl: int = CACHE_TTL_SECONDS) -> None:
        self._ttl = ttl
        self._lock = threading.Lock()
        self._data: dict[str, tuple[float, str]] = {}

    def get(self, key: str) -> str | None:
        now = time.monotonic()
        with self._lock:
            entry = self._data.get(key)
            if not entry:
                return None
            expires_at, url = entry
            if now >= expires_at:
                del self._data[key]
                return None
            return url

    def set(self, key: str, url: str) -> None:
        with self._lock:
            self._data[key] = (time.monotonic() + self._ttl, url)


video_cache = VideoCache()


def build_target_url(slug: str) -> str:
    clean_slug = slug.lstrip("/")
    target = urljoin(BASE_URL, clean_slug)
    if request.query_string:
        target = f"{target}?{request.query_string.decode('utf-8', errors='ignore')}"
    return target


def extract_player_params(html: str) -> tuple[str | None, list[dict]]:
    soup = BeautifulSoup(html, "html.parser")
    csrf_el = soup.find("meta", attrs={"name": "csrf-token"})
    csrf_token = csrf_el.get("content") if csrf_el else None

    match = re.search(r"x-data\s*=\s*\"bx\(JSON\.parse\('([^']+)'\)\)\"", html)
    if not match:
        return csrf_token, []

    raw_json = match.group(1).encode("utf-8").decode("unicode_escape")
    return csrf_token, json.loads(raw_json)


def resolve_px(
    session: requests.Session, csrf_token: str, item: dict, referer: str
) -> dict | None:
    resp = session.post(
        urljoin(BASE_URL, "/px"),
        data={"i": str(item["i"]), "s": str(item["s"])},
        headers={
            "X-CSRF-TOKEN": csrf_token,
            "X-Requested-With": "XMLHttpRequest",
            "Accept": "application/json",
            "Referer": referer,
            "Origin": BASE_URL.rstrip("/"),
        },
        timeout=15,
    )
    resp.raise_for_status()
    return resp.json()


def fetch_embed_html(session: requests.Session, embed_url: str, referer: str) -> str:
    resp = session.get(
        embed_url,
        headers={
            "Referer": referer,
            "Origin": referer.rstrip("/"),
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        },
        timeout=15,
        allow_redirects=True,
    )
    resp.raise_for_status()
    return resp.text


def extract_beplayer_args(embed_html: str) -> tuple[str | None, str | None]:
    match = re.search(
        r"bePlayer\s*\(\s*"
        r"(?:'((?:\\.|[^'\\])*)'|\"((?:\\.|[^\"\\])*)\")\s*,\s*"
        r"(?:'((?:\\.|[^'\\])*)'|\"((?:\\.|[^\"\\])*)\")",
        embed_html,
        flags=re.S,
    )
    if not match:
        return None, None

    hash_val = match.group(1) if match.group(1) is not None else match.group(2)
    set_raw = match.group(3) if match.group(3) is not None else match.group(4)
    set_clean = set_raw.replace("\\'", "'")
    return hash_val, set_clean


def evp_bytes_to_key(
    password: bytes, salt: bytes, key_len: int = 32, iv_len: int = 16
) -> tuple[bytes, bytes]:
    derived = b""
    prev = b""
    while len(derived) < key_len + iv_len:
        prev = hashlib.md5(prev + password + salt).digest()
        derived += prev
    return derived[:key_len], derived[key_len : key_len + iv_len]


def decrypt_setparams_python(hash_val: str, set_json_str: str) -> dict | None:
    try:
        payload = json.loads(set_json_str)
    except json.JSONDecodeError:
        return None

    ct_b64 = payload.get("ct")
    if not ct_b64:
        return None

    raw = base64.b64decode(ct_b64)
    salt = None

    if payload.get("s"):
        salt = bytes.fromhex(payload["s"])
    elif raw.startswith(b"Salted__") and len(raw) >= 16:
        salt = raw[8:16]
        raw = raw[16:]

    if not salt:
        return None

    key, iv = evp_bytes_to_key(hash_val.encode("utf-8"), salt, key_len=32, iv_len=16)
    if payload.get("iv"):
        iv = bytes.fromhex(payload["iv"])

    cipher = AES.new(key, AES.MODE_CBC, iv)
    decrypted_bytes = unpad(cipher.decrypt(raw), AES.block_size)
    return json.loads(decrypted_bytes.decode("utf-8"))


def resolve_video_url(target_url: str) -> str | None:
    with requests.Session() as session:
        session.headers.update(HEADERS)

        page_resp = session.get(target_url, timeout=15)
        page_resp.raise_for_status()

        csrf_token, sources = extract_player_params(page_resp.text)
        if not csrf_token or not sources:
            return None

        for src in sources:
            px_data = resolve_px(session, csrf_token, src, referer=target_url)
            embed_url = px_data.get("u") if px_data else None
            if not embed_url:
                continue

            embed_html = fetch_embed_html(session, embed_url, referer=target_url)
            hash_val, set_json_str = extract_beplayer_args(embed_html)
            if not hash_val or not set_json_str:
                continue

            setparams = decrypt_setparams_python(hash_val, set_json_str)
            if not setparams:
                continue

            video_url = setparams.get("video_location")
            if video_url:
                return video_url

    return None


@app.route("/", defaults={"slug": ""})
@app.route("/<path:slug>")
def watch_by_slug(slug: str):
    if not slug:
        return jsonify({"error": "Slug belirtilmedi"}), 400

    cache_key = f"{slug.lstrip('/')}?{request.query_string.decode('utf-8', errors='ignore')}"
    cached_url = video_cache.get(cache_key)
    if cached_url:
        return redirect(cached_url, code=302)

    target_url = build_target_url(slug)

    try:
        video_url = resolve_video_url(target_url)
    except requests.RequestException as exc:
        return jsonify({"error": "Hedef sunucuya erişilemedi", "detail": str(exc)}), 502

    if not video_url:
        return jsonify({"error": "Video URL bulunamadı", "target": target_url}), 404

    video_cache.set(cache_key, video_url)
    return redirect(video_url, code=302)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)
