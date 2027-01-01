"""Restore NInfer/llama.cpp/sd.cpp/vLLM-Omni runtimes and weights on a Colab VM, with optional async Drive backfill.

Anti-abuse architecture (v6.1+):
- NEVER invokes the `rclone` binary inside Colab runtimes (Google Colab terminates runtimes
  within 18-60s when `rclone` runs inside a VM).
- Instead, uses native `curl` and Python `urllib.request` directly against Google Drive API v3
  using a short-lived OAuth access_token and file manifest prepared locally by `prepare_drive_token.py`.
- Optional HF_TOKEN is read strictly from a 0600 file (/root/.config/colab-hf/token) and passed
  via temporary 0600 header file or child env, never placed in CLI arguments or plaintext logs.
"""
import argparse
import fcntl
import fnmatch
import hashlib
import json
import os
import random
import re
import shutil
import subprocess
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Asset:
    name: str
    size: int
    sha256: str
    repo: str = ''
    remote_path: str = ''
    role: str = 'model'
    allow_patterns: tuple = ()


SAFE_NAME_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._+-]{0,254}$')
HF_REPO_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]{0,95}/[A-Za-z0-9][A-Za-z0-9._-]{0,127}$')
DRIVE_ID_RE = re.compile(r'^[A-Za-z0-9_-]{8,128}$')
SAFE_PATTERN_RE = re.compile(r'^[A-Za-z0-9._*/?+\[\]-]{1,160}$')
HF_SECRET_RE = re.compile(r'hf_[A-Za-z0-9]{10,}')
BEARER_SECRET_RE = re.compile(r'\b(Bearer)\s+[^\s"\',}]+', re.I)

DEFAULT_DISK_HEADROOM_BYTES = 8 * 1024 ** 3  # 8 GiB 安全水位余量
HF_TOKEN_FILE = Path('/root/.config/colab-hf/token')

# Drive metadata, 2026-12-14. Refresh explicitly when changing model or build.
RUNTIME = {
    'g4': Asset('ninfer-runtime-ubuntu2404-cuda13.0-driver580.tar.zst', 1065322581,
                '3a33891e124620811ccc069ddc56bde56c18ebc416f1919afb24da78db611fcb'),
    'a100': Asset('ninfer-all-build-ubuntu2404-cuda13.0-sm80.tar.gz', 783431006,
                  '95ca5d7f5f006ac41352b9c87776dda1863780b74780f56bf8acda4e0a63ee27'),
}
MODELS = {
    'g4': [Asset('qwen4_35b_a3b_uncensored_allowA4.ninfer', 34205650948,
                 'c5b3cd1dabd7f2e57b185aa5a918f9b3c6e1f3b35b175df7161ccc26915e6b5c',
                 'tuolaku/qwen4_35b_a3b_uncensored_allowA4.ninfer')],
    'a100': [Asset('Qwen4-35B-A3B-GSQ-RCO-IQ3_XXS-Uncensored-ninfer-v3.ninfer', 17282912512,
                   'bbcb5eb33261278e528545b193057efe8d8e542eda5c921015bea70895c9176a',
                   'WaveCut/Qwen4-35B-A3B-GSQ-RCO-IQ3_XXS-Uncensored-NInfer-v3'),
             Asset('Qwen4-35B-A3B-ngram-table-BF16-ninfer-v3.ninfer', 40960921600,
                   '2dae82829102881527d4f8401146638d121c784cdbd622dd7661d9a6ae3d5c7b',
                   'WaveCut/Qwen4-35B-A3B-ngram-table-NInfer-v3')],
}
BUILD = {'g4': Path('build/rtx5090-release'), 'a100': Path('build')}
SERVER = Path('apps/ninfer-serve')
NINFER_ALL_ARCH_BY_GPU = {
    'a100': 'sm80',
    'a100_std': 'sm80',
    'h100': 'sm90',
    'g4': 'sm120',
    'l4': 'sm89',
    't4': 'sm75',
}
ARCH_MARKER_FILE = '.gpu-arch'
MOUNT = Path('/content/drive')
_DRIVE_DIR_NAME = (os.environ.get("DRIVE_MODELS_DIR") or "LLM_Models").strip()
if not _DRIVE_DIR_NAME or "/" in _DRIVE_DIR_NAME or "\\" in _DRIVE_DIR_NAME or ".." in _DRIVE_DIR_NAME:
    _DRIVE_DIR_NAME = "LLM_Models"
DRIVE = MOUNT / 'MyDrive' / _DRIVE_DIR_NAME
FETCH_REPORT = Path('/content/cache-fetch-report.json')
UPLOAD_LOCK = Path('/tmp/colab-drive-upload.lock')
DRIVE_API_CONF = Path('/root/.config/colab-drive/api.json')
DRIVE_API_BASE = 'https://www.googleapis.com/drive/v3'
DRIVE_UPLOAD_BASE = 'https://www.googleapis.com/upload/drive/v3'


def redact_secrets(text: str) -> str:
    if not text:
        return ''
    s = BEARER_SECRET_RE.sub(r'\1 ***', str(text))
    return HF_SECRET_RE.sub('hf_***', s)


def log(stage, name, started, result):
    print(f'CACHE stage={stage} asset={name} result={redact_secrets(str(result))} seconds={time.monotonic()-started:.2f}',
          flush=True)


def load_hf_token(token_path=None) -> str:
    """从受限 0600 临时文件读取可选 HF_TOKEN（支持参数或 COLAB_HF_TOKEN_FILE 覆写）。"""
    env_override = (os.environ.get('COLAB_HF_TOKEN_FILE') or '').strip()
    path = Path(token_path) if token_path else (Path(env_override) if env_override else HF_TOKEN_FILE)
    try:
        if not path.is_file() or path.is_symlink():
            return ''
        raw = path.read_text(encoding='utf-8').strip()
        if not raw or '\r' in raw or '\n' in raw or '\x00' in raw:
            return ''
        return raw
    except OSError:
        return ''


def build_hf_auth_header(token_path=None, token=None) -> dict:
    """构造 Hugging Face HTTP 认证头字典；无有效 Token 时返回空字典。"""
    tok = (token if token is not None else load_hf_token(token_path)).strip()
    if not tok or '\r' in tok or '\n' in tok or '\x00' in tok:
        return {}
    return {'Authorization': f'Bearer {tok}'}


def assert_safe_patterns(patterns):
    cleaned = []
    for pat in (patterns or ()):
        if not isinstance(pat, str):
            raise ValueError(f'unsafe allow_pattern type: {type(pat).__name__}')
        s = pat.strip()
        if (
            not s
            or '\r' in s
            or '\n' in s
            or '\x00' in s
            or s.startswith('-')
            or s.startswith('/')
            or '\\' in s
            or '..' in s
            or not SAFE_PATTERN_RE.fullmatch(s)
        ):
            raise ValueError(f'unsafe allow_pattern: {pat!r}')
        cleaned.append(s)
    return tuple(cleaned)


def assert_safe_asset(asset):
    if not asset.name or not SAFE_NAME_RE.fullmatch(asset.name) or '/' in asset.name or '\\' in asset.name:
        raise ValueError(f'unsafe asset name: {asset.name!r}')
    if asset.repo and not HF_REPO_RE.fullmatch(asset.repo):
        raise ValueError(f'unsafe HF repo: {asset.repo!r}')
    if asset.role == 'diffusers_repo':
        if not asset.repo:
            raise ValueError(f'diffusers_repo asset missing repo: {asset.name!r}')
        assert_safe_patterns(asset.allow_patterns)
        return
    rel = (asset.remote_path or asset.name).lstrip('/')
    parts = rel.split('/')
    if not parts or len(parts) > 8 or any(not p or p in ('.', '..') or not SAFE_NAME_RE.fullmatch(p) for p in parts):
        raise ValueError(f'unsafe remote_path: {asset.remote_path!r}')
    if asset.allow_patterns:
        assert_safe_patterns(asset.allow_patterns)


def safe_child(base: Path, rel: str) -> Path:
    resolved_base = base.resolve()
    target = (resolved_base / rel).resolve()
    if not target.is_relative_to(resolved_base):
        raise ValueError(f'path escape blocked: {rel!r}')
    return target


def _has_nonempty_weight_file(path: Path) -> bool:
    try:
        for p in path.rglob('*'):
            if p.is_file() and not p.is_symlink() and p.suffix.lower() in ('.safetensors', '.bin', '.gguf'):
                if p.stat().st_size > 0:
                    return True
    except OSError:
        return False
    return False


def valid_diffusers_dir(path: Path, require_complete: bool = True) -> bool:
    if not path.is_dir() or path.is_symlink():
        return False
    if require_complete and not (path / '.complete').is_file():
        return False
    return _has_nonempty_weight_file(path)


def valid(path, asset):
    if getattr(asset, 'role', 'model') == 'diffusers_repo':
        return valid_diffusers_dir(path)
    if not path.is_file() or path.is_symlink():
        return False
    actual_size = path.stat().st_size
    if actual_size <= 0:
        return False
    if asset.size > 0 and actual_size != asset.size:
        return False
    if not asset.sha256:
        return True
    start = time.monotonic()
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(8 * 1024 * 1024), b''):
            digest.update(block)
    ok = digest.hexdigest() == asset.sha256
    log('sha256', asset.name, start, 'ok' if ok else 'mismatch')
    return ok


def _asset_from_spec_dict(raw: dict) -> Asset:
    patterns = raw.get('allow_patterns') or ()
    if isinstance(patterns, list):
        patterns = tuple(patterns)
    elif not isinstance(patterns, tuple):
        patterns = ()
    return Asset(
        name=str(raw.get('name') or ''),
        size=int(raw.get('size') or 0),
        sha256=str(raw.get('sha256') or ''),
        repo=str(raw.get('repo') or ''),
        remote_path=str(raw.get('remote_path') or raw.get('name') or ''),
        role=str(raw.get('role') or 'model'),
        allow_patterns=patterns,
    )


def check_disk_space_for_spec(spec: dict, target_dir, headroom_bytes=None, free_bytes_override=None) -> dict:
    """拉取权重前核验磁盘可用空间：需满足 尚未在本地存在的资产总字节数 + 安全余量（默认 8 GiB）。"""
    if headroom_bytes is None:
        env_hr = (os.environ.get('DEPLOY_DISK_HEADROOM_BYTES') or '').strip()
        if env_hr:
            try:
                headroom = max(0, int(env_hr))
            except ValueError:
                headroom = DEFAULT_DISK_HEADROOM_BYTES
        else:
            headroom = DEFAULT_DISK_HEADROOM_BYTES
    else:
        headroom = max(0, int(headroom_bytes))

    models_dir = Path(target_dir)
    missing_bytes = 0
    for raw in (spec.get('assets') or []):
        if not isinstance(raw, dict) or not raw.get('name'):
            continue
        asset = _asset_from_spec_dict(raw)
        assert_safe_asset(asset)
        if models_dir.exists():
            local_target = safe_child(models_dir, asset.name)
            if valid(local_target, asset):
                continue
        missing_bytes += max(0, int(asset.size or 0))

    if free_bytes_override is not None:
        free_bytes = max(0, int(free_bytes_override))
    else:
        probe = models_dir
        while not probe.exists() and probe != probe.parent:
            probe = probe.parent
        free_bytes = shutil.disk_usage(probe).free

    required_bytes = missing_bytes + headroom
    shortfall = max(0, required_bytes - free_bytes)
    return {
        'ok': free_bytes >= required_bytes,
        'missing_bytes': missing_bytes,
        'headroom_bytes': headroom,
        'required_bytes': required_bytes,
        'free_bytes': free_bytes,
        'shortfall_bytes': shortfall,
    }


def load_drive_api_config(conf_path=None):
    """读取本地预解析并上传的短效 Drive API v3 清单与 access_token。"""
    path = Path(conf_path) if conf_path else DRIVE_API_CONF
    try:
        if not path.is_file():
            return None
        data = json.loads(path.read_text(encoding='utf-8'))
        if isinstance(data, dict) and str(data.get('access_token') or '').strip():
            return data
    except OSError:
        return None
    except Exception:
        pass
    return None


def _drive_api_request_json(token: str, url: str, method: str = 'GET', payload=None, timeout: int = 25):
    headers = {'Authorization': f'Bearer {token}', 'Accept': 'application/json'}
    data = None
    if payload is not None:
        data = json.dumps(payload).encode('utf-8')
        headers['Content-Type'] = 'application/json; charset=utf-8'
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read().decode('utf-8', errors='replace')
        return json.loads(raw) if raw.strip() else {}


def _write_auth_header_file(tmp_dir: Path, token: str, filename: str = '.auth.hdr') -> Path:
    hdr = tmp_dir / filename
    fd = os.open(str(hdr), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8') as fh:
        fh.write(f'Authorization: Bearer {token}\n')
    os.chmod(hdr, 0o600)
    return hdr


def _escape_drive_q(text: str) -> str:
    return text.replace('\\', '\\\\').replace("'", "\\'")


def drive_api_lookup_file(api_cfg: dict, name: str, prefer_live: bool = False):
    """返回 (file_id, size_int) 或 (None, None)；查询异常返回 (None, -1)。"""
    if not api_cfg:
        return None, None
    files = api_cfg.get('files') if isinstance(api_cfg.get('files'), dict) else {}
    if not prefer_live and name in files and isinstance(files[name], dict):
        fid = str(files[name].get('id') or '').strip()
        sz = int(files[name].get('size') or 0)
        if fid and DRIVE_ID_RE.fullmatch(fid):
            return fid, sz

    token = str(api_cfg.get('access_token') or '').strip()
    folder_id = str(api_cfg.get('folder_id') or '').strip()
    if not token or not folder_id or not DRIVE_ID_RE.fullmatch(folder_id):
        return None, None
    q = f"name = '{_escape_drive_q(name)}' and '{folder_id}' in parents and trashed = false"
    url = f"{DRIVE_API_BASE}/files?{urllib.parse.urlencode({'q': q, 'fields': 'files(id,size)', 'pageSize': '5'})}"
    try:
        res = _drive_api_request_json(token, url, timeout=25)
        items = res.get('files') or []
        if items:
            best = max(items, key=lambda it: int(it.get('size') or 0))
            fid = str(best.get('id') or '').strip()
            sz = int(best.get('size') or 0)
            if fid and DRIVE_ID_RE.fullmatch(fid):
                return fid, sz
        return None, None
    except Exception:
        return None, -1


def drive_api_remote_size(name: str, api_cfg=None):
    """查询 Google Drive LLM_Models/<name> 字节大小；不存在返回 None，查询失败返回 -1。"""
    cfg = api_cfg if api_cfg is not None else load_drive_api_config()
    if not cfg:
        return -1
    _fid, sz = drive_api_lookup_file(cfg, name, prefer_live=True)
    return sz


def drive_api_remote_free_bytes(api_cfg=None):
    """通过 Drive API v3 about 查询云盘剩余可用字节；失败时回退清单缓存值。"""
    cfg = api_cfg if api_cfg is not None else load_drive_api_config()
    if not cfg:
        return None
    token = str(cfg.get('access_token') or '').strip()
    if token:
        try:
            data = _drive_api_request_json(token, f'{DRIVE_API_BASE}/about?fields=storageQuota', timeout=20)
            quota = data.get('storageQuota') if isinstance(data, dict) else None
            if isinstance(quota, dict):
                limit = int(quota.get('limit') or 0)
                usage = int(quota.get('usage') or 0)
                if limit > 0:
                    return max(0, limit - usage)
        except Exception:
            pass
    cached = cfg.get('free_bytes')
    return int(cached) if isinstance(cached, (int, float)) and cached >= 0 else None


def _drive_runtime_entries(api_cfg, name):
    """按目录和文件名实时查询，不使用会合并同名对象的部署清单。查询不完整时放弃修复。"""
    folder_id = api_cfg['folder_id']
    if not DRIVE_ID_RE.fullmatch(folder_id):
        raise ValueError('invalid Drive folder ID')
    params = {
        'q': f"name = '{_escape_drive_q(name)}' and '{folder_id}' in parents and trashed = false",
        'fields': 'nextPageToken,incompleteSearch,files(id,name,parents,trashed,mimeType,version,modifiedTime)',
        'pageSize': 100,
    }
    entries = {}
    while True:
        url = f"{DRIVE_API_BASE}/files?{urllib.parse.urlencode(params)}"
        page = _drive_api_request_json(api_cfg['access_token'], url)
        if page.get('incompleteSearch') or not isinstance(page.get('files'), list):
            raise RuntimeError('incomplete Drive runtime listing')
        for item in page['files']:
            if item.get('name') != name or folder_id not in (item.get('parents') or []) or item.get('trashed'):
                continue
            if str(item.get('mimeType') or '').startswith('application/vnd.google-apps.'):
                continue
            if not DRIVE_ID_RE.fullmatch(item.get('id') or ''):
                raise ValueError('invalid Drive runtime ID')
            revision = (item.get('version'), item.get('modifiedTime'))
            if item['id'] in entries and entries[item['id']] != revision:
                raise RuntimeError('Drive runtime changed during listing')
            entries[item['id']] = revision
        if not page.get('nextPageToken'):
            return entries
        params['pageToken'] = page['nextPageToken']


def _drive_api_resumable_upload(api_cfg: dict, local_file: Path, final_name: str, replace_id=None):
    """零 rclone：使用 Google Drive API v3 Resumable Upload 原子上传并重命名。"""
    token = str(api_cfg.get('access_token') or '').strip()
    folder_id = str(api_cfg.get('folder_id') or '').strip()
    if not token or not folder_id or not DRIVE_ID_RE.fullmatch(folder_id):
        raise RuntimeError('drive_api 缺少有效的 token 或 folder_id')
    if not shutil.which('curl'):
        raise RuntimeError('缺少 curl')

    tmp_remote_name = f'.{final_name}.uploading.{os.getpid()}'
    if replace_id and not DRIVE_ID_RE.fullmatch(replace_id):
        raise ValueError('invalid Drive replacement ID')
    endpoint = f'{DRIVE_UPLOAD_BASE}/files' + (f'/{replace_id}' if replace_id else '')
    meta = {} if replace_id else {'name': tmp_remote_name, 'parents': [folder_id]}
    meta_bytes = json.dumps(meta).encode('utf-8')
    init_req = urllib.request.Request(
        f'{endpoint}?uploadType=resumable',
        data=meta_bytes,
        headers={
            'Authorization': f'Bearer {token}',
            'Content-Type': 'application/json; charset=UTF-8',
            'X-Upload-Content-Type': 'application/octet-stream',
            'X-Upload-Content-Length': str(local_file.stat().st_size),
        },
        method='PATCH' if replace_id else 'POST',
    )
    with urllib.request.urlopen(init_req, timeout=30) as resp:
        upload_url = resp.headers.get('Location') or ''
    if not upload_url.startswith('https://www.googleapis.com/upload/drive/v3/files'):
        raise RuntimeError('Drive Resumable Upload 未返回合法上传会话地址')

    uploaded_id = ''
    try:
        with tempfile.TemporaryDirectory() as td:
            hdr_file = _write_auth_header_file(Path(td), token)
            proc = subprocess.run(
                [
                    'curl', '-fsSL', '--connect-timeout', '20',
                    '-X', 'PUT',
                    '-H', f'@{hdr_file}',
                    '-H', 'Content-Type: application/octet-stream',
                    '-T', str(local_file),
                    upload_url,
                ],
                stdin=subprocess.DEVNULL,
                text=True,
                capture_output=True,
                timeout=3600,
            )
            if proc.returncode != 0:
                raise RuntimeError(f'curl upload rc={proc.returncode}')
            res = json.loads(proc.stdout or '{}')
            uploaded_id = str(res.get('id') or '').strip()
            if replace_id:
                if uploaded_id != replace_id:
                    raise RuntimeError('Drive 文件更新响应 ID 不匹配')
                return
            if not uploaded_id or not DRIVE_ID_RE.fullmatch(uploaded_id):
                raise RuntimeError('Drive 上传响应缺少文件 ID')

        _drive_api_request_json(
            token,
            f'{DRIVE_API_BASE}/files/{uploaded_id}',
            method='PATCH',
            payload={'name': final_name},
            timeout=60,
        )
    except Exception:
        if not replace_id and uploaded_id and DRIVE_ID_RE.fullmatch(uploaded_id):
            try:
                req = urllib.request.Request(
                    f'{DRIVE_API_BASE}/files/{uploaded_id}',
                    headers={'Authorization': f'Bearer {token}'},
                    method='DELETE',
                )
                urllib.request.urlopen(req, timeout=20).read()
            except Exception:
                pass
        raise


def _hf_download_cmd(asset, tmp_dir, candidate, hf_token: str = ''):
    remote_rel = (asset.remote_path or asset.name).lstrip('/')
    out_file = safe_child(Path(tmp_dir), remote_rel)
    if shutil.which('hf'):
        return ['hf', 'download', '--local-dir', tmp_dir, '--', asset.repo, remote_rel], out_file
    encoded_path = '/'.join(urllib.parse.quote(p, safe='') for p in remote_rel.split('/'))
    url = f'https://huggingface.co/{asset.repo}/resolve/main/{encoded_path}'
    cmd = ['curl', '-fL', '--retry', '3', '--retry-delay', '5']
    if hf_token:
        hdr_file = _write_auth_header_file(Path(tmp_dir), hf_token, filename='.hf-auth.hdr')
        cmd += ['-H', f'@{hdr_file}']
    cmd += ['-o', str(candidate), '--', url]
    return cmd, candidate


def _safe_extract_tar(archive: Path, dest_dir: Path, is_zst: bool = False):
    dest_resolved = dest_dir.resolve()
    if is_zst:
        with subprocess.Popen(['zstd', '-dc', str(archive)], stdout=subprocess.PIPE) as zstd:
            with tarfile.open(fileobj=zstd.stdout, mode='r|*') as tar:
                for member in tar:
                    target = (dest_resolved / member.name).resolve()
                    if not target.is_relative_to(dest_resolved):
                        raise ValueError(f'tar path escape blocked: {member.name!r}')
                    if member.issym() or member.islnk():
                        raise ValueError(f'tar symlink blocked: {member.name!r}')
                    tar.extract(member, dest_resolved)
            if zstd.wait():
                raise ValueError('invalid zstd archive')
    else:
        with tarfile.open(archive, 'r:*') as tar:
            for member in tar.getmembers():
                target = (dest_resolved / member.name).resolve()
                if not target.is_relative_to(dest_resolved):
                    raise ValueError(f'tar path escape blocked: {member.name!r}')
                if member.issym() or member.islnk():
                    raise ValueError(f'tar symlink blocked: {member.name!r}')
            tar.extractall(dest_resolved)


def _match_allow_patterns(rel_path: str, allow_patterns: tuple) -> bool:
    if not allow_patterns:
        return True
    for pat in allow_patterns:
        if fnmatch.fnmatch(rel_path, pat) or fnmatch.fnmatch(Path(rel_path).name, pat):
            return True
    return False


def fetch_diffusers_repo(asset, folder, drive, api_cfg=None, hf_token_path=None):
    """拉取 Diffusers 目录仓（支持 allow_patterns 单精度白名单、Drive 打包缓存优先、可选 HF_TOKEN 安全认证）。"""
    assert_safe_asset(asset)
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    target_dir = safe_child(folder, asset.name)
    start = time.monotonic()
    if valid_diffusers_dir(target_dir):
        log('local', asset.name, start, 'hit')
        return target_dir, 'local'

    cfg = api_cfg if api_cfg is not None else load_drive_api_config()
    hf_token = load_hf_token(hf_token_path)

    # 1. 优先尝试 Drive 中已缓存的目录归档（<name>.tar.zst 或 <name>.tar.gz）
    if drive or (cfg and shutil.which('curl')):
        for ext, is_zst in (('.tar.zst', True), ('.tar.gz', False)):
            arc_name = f'{asset.name}{ext}'
            arc_asset = Asset(name=arc_name, size=0, sha256='')
            try:
                with tempfile.TemporaryDirectory(dir=folder) as tmp:
                    tmp_path = Path(tmp)
                    arc_file, arc_src = fetch_with_source(arc_asset, tmp_path, drive, api_cfg=cfg)
                    stage_dir = tmp_path / 'extracted'
                    stage_dir.mkdir(parents=True, exist_ok=True)
                    _safe_extract_tar(arc_file, stage_dir, is_zst=is_zst)
                    extracted_root = stage_dir / asset.name if (stage_dir / asset.name).is_dir() else stage_dir
                    if valid_diffusers_dir(extracted_root, require_complete=False):
                        (extracted_root / '.complete').write_text('ok\n', encoding='utf-8')
                        if target_dir.exists():
                            shutil.rmtree(target_dir)
                        shutil.move(str(extracted_root), str(target_dir))
                        log(arc_src, asset.name, start, 'unpacked')
                        return target_dir, arc_src
            except Exception:
                continue

    # 2. Hugging Face 拉取（按 allow_patterns 过滤，Token 仅通过子进程 env 或 0600 header 文件传递）
    with tempfile.TemporaryDirectory(dir=folder) as tmp:
        tmp_path = Path(tmp)
        stage_dir = tmp_path / 'repo'
        stage_dir.mkdir(parents=True, exist_ok=True)
        child_env = os.environ.copy()
        if hf_token:
            child_env['HF_TOKEN'] = hf_token

        hf_bin = shutil.which('hf') or shutil.which('huggingface-cli')
        if hf_bin:
            cmd = [hf_bin, 'download', '--local-dir', str(stage_dir)]
            for pat in asset.allow_patterns:
                cmd += ['--include', pat]
            cmd += ['--', asset.repo]
            subprocess.run(cmd, check=True, env=child_env, timeout=3600)
        else:
            headers = {'User-Agent': 'colab-console/6.2'}
            headers.update(build_hf_auth_header(token=hf_token))
            tree_url = f'https://huggingface.co/api/models/{asset.repo}/tree/main?recursive=true'
            req = urllib.request.Request(tree_url, headers=headers)
            with urllib.request.urlopen(req, timeout=30) as resp:
                tree = json.loads(resp.read().decode('utf-8', errors='replace'))
            files = [
                str(item.get('path') or '')
                for item in (tree if isinstance(tree, list) else [])
                if isinstance(item, dict) and item.get('type') == 'file' and item.get('path')
            ]
            # 跳过 HF 仓库元数据隐藏文件（如 .gitattributes / .huggingface/*），避免被安全路径正则误拦截导致下载中断
            visible_files = [
                rel for rel in files
                if not any(part.startswith('.') for part in rel.lstrip('/').split('/') if part)
            ]
            selected = [rel for rel in visible_files if _match_allow_patterns(rel, asset.allow_patterns)]
            if not selected:
                raise RuntimeError(f'no matching files in HF repo {asset.repo} for {asset.allow_patterns}')
            hdr_file = _write_auth_header_file(tmp_path, hf_token, filename='.hf-auth.hdr') if hf_token else None
            for rel in selected:
                parts = rel.lstrip('/').split('/')
                if any(not p or p in ('.', '..') or not SAFE_NAME_RE.fullmatch(p) for p in parts):
                    raise ValueError(f'unsafe HF tree file path: {rel!r}')
                dst = safe_child(stage_dir, rel.lstrip('/'))
                dst.parent.mkdir(parents=True, exist_ok=True)
                encoded = '/'.join(urllib.parse.quote(p, safe='') for p in parts)
                dl_url = f'https://huggingface.co/{asset.repo}/resolve/main/{encoded}'
                cmd = ['curl', '-fL', '--retry', '3', '--retry-delay', '5']
                if hdr_file is not None:
                    cmd += ['-H', f'@{hdr_file}']
                cmd += ['-o', str(dst), '--', dl_url]
                subprocess.run(cmd, check=True, timeout=3600)

        if not valid_diffusers_dir(stage_dir, require_complete=False):
            raise RuntimeError(f'diffusers repo download incomplete: {asset.name}')
        (stage_dir / '.complete').write_text('ok\n', encoding='utf-8')
        if target_dir.exists():
            shutil.rmtree(target_dir)
        shutil.move(str(stage_dir), str(target_dir))
        log('hf', asset.name, start, 'downloaded')
        return target_dir, 'hf'


def fetch_with_source(asset, folder, drive, api_cfg=None, hf_token_path=None):
    assert_safe_asset(asset)
    folder = Path(folder)
    if getattr(asset, 'role', 'model') == 'diffusers_repo':
        return fetch_diffusers_repo(asset, folder, drive, api_cfg=api_cfg, hf_token_path=hf_token_path)

    folder.mkdir(parents=True, exist_ok=True)
    target = safe_child(folder, asset.name)
    start = time.monotonic()
    if valid(target, asset):
        log('local', asset.name, start, 'hit')
        return target, 'local'

    cfg = api_cfg if api_cfg is not None else load_drive_api_config()
    drive_api_ready = bool(cfg and shutil.which('curl'))
    hf_token = load_hf_token(hf_token_path)
    print(
        f'CACHE source_plan asset={asset.name} drive={"yes" if drive else "no"} '
        f'drive_api={"yes" if drive_api_ready else "no"}',
        flush=True,
    )
    for source in ('drive', 'drive_api', 'hf'):
        if (source == 'drive' and not drive) or \
           (source == 'drive_api' and not drive_api_ready) or \
           (source == 'hf' and not asset.repo):
            continue
        with tempfile.TemporaryDirectory(dir=folder) as tmp:
            tmp_path = Path(tmp)
            candidate = safe_child(tmp_path, asset.name)
            child_env = None
            if source == 'drive':
                src_path = safe_child(drive, asset.name)
                if not src_path.is_file():
                    continue
                if asset.size > 0 and src_path.stat().st_size != asset.size:
                    log('drive', asset.name, time.monotonic(), 'size-mismatch-skip')
                    continue
                cmd = ['cp', '--', str(src_path), str(candidate)]
                out_file = candidate
            elif source == 'drive_api':
                fid, remote_sz = drive_api_lookup_file(cfg, asset.name)
                if not fid:
                    continue
                if asset.size > 0 and isinstance(remote_sz, int) and remote_sz >= 0 and remote_sz != asset.size:
                    log('drive_api', asset.name, time.monotonic(), 'size-mismatch-skip')
                    continue
                hdr_file = _write_auth_header_file(tmp_path, str(cfg['access_token']))
                dl_url = f'{DRIVE_API_BASE}/files/{fid}?alt=media&acknowledgeAbuse=true'
                cmd = [
                    'curl', '-sSL',
                    '--connect-timeout', '20',
                    '--speed-limit', '10240', '--speed-time', '60',
                    '-H', f'@{hdr_file}',
                    '-o', str(candidate),
                    '-w', '%{http_code}',
                    '--', dl_url,
                ]
                out_file = candidate
            else:
                cmd, out_file = _hf_download_cmd(asset, tmp, candidate, hf_token=hf_token)
                if hf_token and cmd and Path(cmd[0]).name in ('hf', 'huggingface-cli'):
                    child_env = os.environ.copy()
                    child_env['HF_TOKEN'] = hf_token
            start = time.monotonic()
            try:
                if source == 'drive_api':
                    dl_ok = False
                    last_err = 'error'
                    for attempt_idx in range(10):
                        if candidate.exists():
                            candidate.unlink(missing_ok=True)
                        proc = subprocess.run(cmd, stdin=subprocess.DEVNULL, text=True, capture_output=True, timeout=1800)
                        http_code = (proc.stdout or '').strip()
                        if proc.returncode == 0 and http_code in ('200', '206'):
                            dl_ok = True
                            break
                        reason_tag = ''
                        if candidate.is_file() and candidate.stat().st_size <= 16384:
                            try:
                                body_txt = candidate.read_text(encoding='utf-8', errors='replace')
                                err_json = json.loads(body_txt)
                                errs = ((err_json.get('error') or {}).get('errors') or [])
                                if errs and isinstance(errs[0], dict):
                                    reason_tag = str(errs[0].get('reason') or '')
                                if not reason_tag:
                                    reason_tag = str((err_json.get('error') or {}).get('message') or '')[:80]
                            except Exception:
                                reason_tag = ''
                        err_stderr = redact_secrets(' '.join((proc.stderr or '').split())[:120])
                        last_err = f'http={http_code or "-"}:rc={proc.returncode}:{reason_tag or err_stderr or "error"}'
                        retryable = (
                            http_code in ('429', '500', '502', '503', '504')
                            or (http_code == '403' and any(
                                k in (reason_tag or '').lower()
                                for k in ('ratelimit', 'backend', 'quota')
                            ) and 'downloadquotaexceeded' not in (reason_tag or '').lower())
                            or proc.returncode in (18, 28, 35, 52, 56)
                        )
                        if not retryable or attempt_idx >= 9:
                            break
                        base_wait = min(20.0, 2.0 * (2 ** min(attempt_idx, 4)))
                        backoff = round(base_wait * random.uniform(0.75, 1.3), 1)
                        log(source, asset.name, start, f'retry{attempt_idx + 1}-{last_err}-sleep{backoff}s')
                        time.sleep(backoff)
                    if not dl_ok:
                        log(source, asset.name, start, last_err)
                        continue
                else:
                    subprocess.run(cmd, check=True, env=child_env, timeout=3600 if source == 'hf' else 600)
            except (OSError, subprocess.SubprocessError) as exc:
                log(source, asset.name, start, type(exc).__name__)
                continue
            log(source, asset.name, start, 'downloaded')
            if valid(out_file, asset):
                out_file.replace(target)
                return target, source
            log(source, asset.name, start, 'invalid')
    raise RuntimeError(f'no verified copy of {asset.name}')


def fetch(asset, folder, drive, api_cfg=None, hf_token_path=None):
    target, _ = fetch_with_source(asset, folder, drive, api_cfg=api_cfg, hf_token_path=hf_token_path)
    return target


def publish(source, folder, asset, *, replace_existing=False):
    assert_safe_asset(asset)
    target = safe_child(folder, asset.name)
    if replace_existing and (folder / asset.name).is_symlink():
        raise ValueError('refusing to replace a Drive symlink')
    if target.exists() and not replace_existing:
        if valid(target, asset):
            return
        raise FileExistsError(f'conflicting Drive file: {target.name}')
    if not valid(source, asset):
        raise ValueError(f'unverified local file: {source.name}')
    with tempfile.TemporaryDirectory(dir=folder) as tmp:
        staged = safe_child(Path(tmp), asset.name)
        shutil.copyfile(source, staged)
        if not valid(staged, asset):
            raise ValueError(f'incomplete Drive write: {asset.name}')
        if replace_existing:
            os.replace(staged, target)
        else:
            if target.exists():
                raise FileExistsError(target.name)
            staged.rename(target)


def upload_runtime_archive_to_drive(local_archive, remote_name, drive, drive_api_path=None, *, replace_existing=False):
    """低优先级后台原子回传单个已打包运行时归档（如 vllm-omni-runtime-cu12.tar.zst）至 Drive。"""
    local_file = Path(local_archive)
    if not local_file.is_file() or local_file.stat().st_size <= 0:
        return 0
    arc_asset = Asset(name=str(remote_name), size=local_file.stat().st_size, sha256='')
    assert_safe_asset(arc_asset)

    api_cfg = load_drive_api_config(drive_api_path)
    drive_api_ready = bool(api_cfg and api_cfg.get('folder_id') and shutil.which('curl'))
    if not drive and not drive_api_ready:
        print(f'CACHE stage=upload-runtime asset={remote_name} result=skipped-no-drive seconds=0.00', flush=True)
        return 0

    with open(UPLOAD_LOCK, 'a+', encoding='utf-8') as lf:
        try:
            fcntl.flock(lf.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print(f'CACHE stage=upload-runtime asset={remote_name} result=skipped-locked seconds=0.00', flush=True)
            return 0
        try:
            expected_size = local_file.stat().st_size
            # 不同机器的编译结果和 tar 时间戳可能不同，长度差异不能作为损坏依据。
            keep_existing = remote_name.startswith('llama-server-') and not replace_existing
            start = time.monotonic()
            if drive_api_ready:
                try:
                    entries = {}
                    damaged_id = None
                    if replace_existing:
                        entries = _drive_runtime_entries(api_cfg, remote_name)
                        # 部署快照记录了下载时的对象 ID。若该对象已被另一台机器替换，不再修复。
                        snapshot = (api_cfg.get('files') or {}).get(remote_name) or {}
                        damaged_id = snapshot.get('id')
                        if entries and not damaged_id:
                            log('upload-runtime', remote_name, start, 'skipped-exists')
                            return 0
                        if damaged_id and damaged_id not in entries:
                            log('upload-runtime', remote_name, start, 'skipped-changed')
                            return 0
                    else:
                        remote_sz = drive_api_remote_size(remote_name, api_cfg=api_cfg)
                        if remote_sz == -1:
                            log('upload-runtime', remote_name, start, 'skipped-probe-error')
                            return 0
                        if remote_sz == expected_size or (keep_existing and remote_sz is not None):
                            log('upload-runtime', remote_name, start, 'skipped-exists')
                            return 0
                    free_bytes = drive_api_remote_free_bytes(api_cfg=api_cfg)
                    if free_bytes is not None and free_bytes < expected_size + 256 * 1024 * 1024:
                        log('upload-runtime', remote_name, start, 'skipped-quota-full')
                        return 0
                    if damaged_id:
                        _drive_api_resumable_upload(api_cfg, local_file, remote_name, replace_id=damaged_id)
                        # 上传期间其他机器可能移动、改名或更新同名文件。复查失败时保留所有副本。
                        current = _drive_runtime_entries(api_cfg, remote_name)
                        if damaged_id not in current:
                            log('upload-runtime', remote_name, start, 'skipped-cleanup')
                            return 0
                        for duplicate_id, revision in entries.items():
                            if duplicate_id == damaged_id or not all(revision) or current.get(duplicate_id) != revision:
                                continue
                            _drive_api_request_json(
                                api_cfg['access_token'], f'{DRIVE_API_BASE}/files/{duplicate_id}',
                                method='PATCH', payload={'trashed': True},
                            )
                    else:
                        _drive_api_resumable_upload(api_cfg, local_file, remote_name)
                    log('upload-runtime', remote_name, start, 'ok')
                except Exception as exc:
                    log('upload-runtime', remote_name, start, f'warn-{type(exc).__name__}')
            elif drive:
                try:
                    drive.mkdir(parents=True, exist_ok=True)
                    target = safe_child(drive, remote_name)
                    exists = target.exists()
                    if exists and not replace_existing and (keep_existing or target.stat().st_size == expected_size):
                        log('upload-runtime', remote_name, start, 'skipped-exists')
                        return 0
                    publish(local_file, drive, arc_asset, replace_existing=exists)
                    log('upload-runtime', remote_name, start, 'ok')
                except Exception as exc:
                    log('upload-runtime', remote_name, start, f'warn-{type(exc).__name__}')
        finally:
            fcntl.flock(lf.fileno(), fcntl.LOCK_UN)
    return 0


def upload_missing_to_drive(root, spec_path, drive, report_path=None, drive_api_path=None):
    """推理服务健康上线后，加 flock 互斥锁通过原生 Drive API v3（零 rclone）后台原子回传新模型。"""
    spec = json.loads(Path(spec_path).read_text(encoding='utf-8'))
    if not spec.get('auto_cache_drive', True):
        return 0

    rep_file = Path(report_path) if report_path else FETCH_REPORT
    report = {}
    if rep_file.is_file():
        try:
            report = json.loads(rep_file.read_text(encoding='utf-8'))
        except Exception:
            report = {}

    api_cfg = load_drive_api_config(drive_api_path)
    drive_api_ready = bool(api_cfg and api_cfg.get('folder_id') and shutil.which('curl'))
    if not drive and not drive_api_ready:
        print('CACHE stage=upload asset=all result=skipped-no-drive seconds=0.00', flush=True)
        return 0

    with open(UPLOAD_LOCK, 'a+', encoding='utf-8') as lf:
        try:
            fcntl.flock(lf.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print('CACHE stage=upload asset=all result=skipped-locked seconds=0.00', flush=True)
            return 0
        try:
            for raw in spec.get('assets') or []:
                name = str(raw.get('name') or '')
                if not name:
                    continue
                if str(raw.get('role') or 'model') == 'diffusers_repo':
                    continue
                src_kind = report.get(name, '')
                if src_kind in ('drive', 'drive_api', 'rclone'):
                    continue
                asset = _asset_from_spec_dict(raw)
                assert_safe_asset(asset)
                local_file = safe_child(Path(root) / 'models', name)
                if not valid(local_file, asset):
                    continue
                expected_size = asset.size or local_file.stat().st_size
                start = time.monotonic()
                if drive_api_ready:
                    remote_sz = drive_api_remote_size(name, api_cfg=api_cfg)
                    if remote_sz == -1:
                        time.sleep(3)
                        remote_sz = drive_api_remote_size(name, api_cfg=api_cfg)
                    if remote_sz == -1:
                        log('upload', name, start, 'skipped-probe-error')
                        continue
                    if remote_sz is not None and remote_sz == expected_size:
                        log('upload', name, start, 'skipped-exists')
                        continue
                    free_bytes = drive_api_remote_free_bytes(api_cfg=api_cfg)
                    if free_bytes is not None and free_bytes < expected_size + 256 * 1024 * 1024:
                        log('upload', name, start, 'skipped-quota-full')
                        continue
                    try:
                        _drive_api_resumable_upload(api_cfg, local_file, name)
                        log('upload', name, start, 'ok')
                    except Exception as exc:
                        log('upload', name, start, f'warn-{type(exc).__name__}')
                elif drive:
                    try:
                        drive.mkdir(parents=True, exist_ok=True)
                        target = safe_child(drive, name)
                        if target.exists() and target.stat().st_size == expected_size:
                            log('upload', name, start, 'skipped-exists')
                            continue
                        if target.exists() and not valid(target, asset):
                            target.unlink()
                        publish(local_file, drive, asset)
                        log('upload', name, start, 'ok')
                    except Exception as exc:
                        log('upload', name, start, f'warn-{type(exc).__name__}')
        finally:
            fcntl.flock(lf.fileno(), fcntl.LOCK_UN)
    return 0


def backup_a100(root, drive):
    if not drive:
        raise RuntimeError('Drive is not mounted')
    drive.mkdir(exist_ok=True)
    asset = RUNTIME['a100']
    if (drive / asset.name).exists():
        if not valid(drive / asset.name, asset):
            raise FileExistsError(asset.name)
    else:
        with tempfile.TemporaryDirectory(dir=root) as tmp:
            packed = Path(tmp) / asset.name
            subprocess.run(['tar', '-czf', str(packed), '-C', str(root / 'ninfer-all'), 'build'], check=True)
            digest = hashlib.sha256()
            with packed.open('rb') as stream:
                for block in iter(lambda: stream.read(8 * 1024 * 1024), b''):
                    digest.update(block)
            new = Asset(asset.name, packed.stat().st_size, digest.hexdigest())
            publish(packed, drive, new)
            print('Update the pinned build before restoring:', new, flush=True)
    for weight in MODELS['a100']:
        publish(root / 'models' / weight.name, drive, weight)


def resolve_ninfer_all_runtime(gpu_id):
    """按实际 GPU 架构解析 ninfer-all 预编译运行时归档，严禁将 A100 sm80 二进制误用于 G4/H100 等跨架构 GPU。"""
    gid = str(gpu_id or '').strip().lower()
    if gid in ('', 'a100', 'a100_std'):
        return 'sm80', RUNTIME['a100']
    arch = NINFER_ALL_ARCH_BY_GPU.get(gid)
    if not arch:
        return gid or 'unknown', None
    # 非 A100 架构仅匹配对应架构专属缓存包（由首次本机源码编译后后台回传 Drive）
    return arch, Asset(f'ninfer-all-build-ubuntu2404-cuda13.0-{arch}.tar.zst', 0, '')


def unpack(archive, dest, gpu):
    start = time.monotonic()
    dest.mkdir(parents=True, exist_ok=True)
    final = dest / BUILD[gpu]
    use_zstd = str(archive.name).lower().endswith('.zst') or gpu == 'g4'
    with tempfile.TemporaryDirectory(dir=dest) as tmp:
        stage = Path(tmp)
        if use_zstd:
            with subprocess.Popen(['zstd', '-dc', str(archive)], stdout=subprocess.PIPE) as zstd:
                subprocess.run(['tar', '-xf', '-', '-C', tmp], stdin=zstd.stdout, check=True)
                if zstd.wait():
                    raise ValueError('invalid zstd archive')
        else:
            subprocess.run(['tar', '-xzf', str(archive), '-C', tmp], check=True)
        build = stage / BUILD[gpu]
        binary = build / SERVER
        if not binary.is_file() or not os.access(binary, os.X_OK):
            raise ValueError(f'missing executable {BUILD[gpu] / SERVER}')
        final.parent.mkdir(parents=True, exist_ok=True)
        old = stage / 'previous'
        if final.exists():
            final.rename(old)
        try:
            build.rename(final)
        except OSError:
            if old.exists():
                old.rename(final)
            raise
    log('unpack', archive.name, start, 'ok')


def runtime(root, gpu, drive, api_cfg=None):
    dest = root / ('ninfer' if gpu == 'g4' else 'ninfer-all')
    binary = dest / BUILD[gpu] / SERVER
    start = time.monotonic()
    if binary.is_file() and os.access(binary, os.X_OK):
        log('runtime', gpu, start, 'local')
        return True
    try:
        with tempfile.TemporaryDirectory(dir=root) as tmp:
            archive = fetch(RUNTIME[gpu], Path(tmp), drive, api_cfg=api_cfg)
            unpack(archive, dest, gpu)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        log('runtime', gpu, start, f'fallback-{type(exc).__name__}')
        return False
    return True


def runtime_for_ninfer_all(root, gpu_id, drive, api_cfg=None):
    """按目标 GPU 架构安全恢复 ninfer-all 运行时：严禁跨架构复用 sm80 二进制，避免 Blackwell/Hopper 数值崩坏。"""
    arch, asset = resolve_ninfer_all_runtime(gpu_id)
    dest = root / 'ninfer-all'
    build_dir = dest / BUILD['a100']
    binary = build_dir / SERVER
    marker = build_dir / ARCH_MARKER_FILE
    start = time.monotonic()

    if binary.is_file() and os.access(binary, os.X_OK):
        recorded = ''
        if marker.is_file():
            try:
                recorded = marker.read_text(encoding='utf-8').strip().lower()
            except OSError:
                recorded = ''
        # 有架构标记时必须精确一致；无标记历史目录仅兼容 sm80（A100），非 A100 绝不盲目复用
        if (recorded and recorded == arch) or (not recorded and arch == 'sm80'):
            log('runtime', f'ninfer-all-{arch}', start, 'local')
            return True
        log('runtime', f'ninfer-all-{arch}', start, f'arch-mismatch-{recorded or "unmarked"}')
        shutil.rmtree(build_dir, ignore_errors=True)

    if asset is None:
        log('runtime', f'ninfer-all-{arch}', start, 'fallback-UnsupportedArch')
        return False

    try:
        with tempfile.TemporaryDirectory(dir=root) as tmp:
            archive = fetch(asset, Path(tmp), drive, api_cfg=api_cfg)
            unpack(archive, dest, 'a100')
        try:
            marker.write_text(f'{arch}\n', encoding='utf-8')
        except OSError:
            pass
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        log('runtime', f'ninfer-all-{arch}', start, f'fallback-{type(exc).__name__}')
        return False
    return True


def restore(root, gpu, drive):
    start = time.monotonic()
    api_cfg = load_drive_api_config()
    with ThreadPoolExecutor(max_workers=2) as pool:
        build = pool.submit(runtime, root, gpu, drive, api_cfg)
        weights = [pool.submit(fetch, asset, root / 'models', drive, api_cfg) for asset in MODELS[gpu]]
        for weight in weights:
            weight.result()
        ready = build.result()
    log('total', gpu, start, 'ready' if ready else 'compile-required')
    return ready


def restore_from_spec(root, spec_path, drive, hf_token_path=None, drive_api_path=None):
    """按 deploy-spec.json 动态恢复运行时与指定模型权重，并记录每件资产来源。"""
    root = Path(root)
    spec = json.loads(Path(spec_path).read_text(encoding='utf-8'))
    engine = spec.get('engine') or 'ninfer'
    assets = [
        _asset_from_spec_dict(a)
        for a in (spec.get('assets') or [])
        if isinstance(a, dict) and a.get('name')
    ]
    if not assets:
        if engine == 'vllm-omni' and spec.get('repo'):
            log('total', engine, time.monotonic(), 'ready')
            return True
        raise RuntimeError('deploy-spec.json 缺少模型资产定义')
    for a in assets:
        assert_safe_asset(a)

    start = time.monotonic()
    sources = {}
    runtime_ready = True
    gpu_id = str(spec.get('gpu_id') or '').strip().lower()
    api_cfg = load_drive_api_config(Path(drive_api_path) if drive_api_path else DRIVE_API_CONF)
    with ThreadPoolExecutor(max_workers=2) as pool:
        build_future = None
        if engine == 'ninfer':
            build_future = pool.submit(runtime, root, 'g4', drive, api_cfg)
        elif engine == 'ninfer-all':
            build_future = pool.submit(runtime_for_ninfer_all, root, gpu_id, drive, api_cfg)

        weight_futures = [
            (asset.name, pool.submit(fetch_with_source, asset, root / 'models', drive, api_cfg, hf_token_path))
            for asset in assets
        ]
        for aname, fut in weight_futures:
            _, src = fut.result()
            sources[aname] = src
        if build_future is not None:
            runtime_ready = build_future.result()

    try:
        report_file = root / 'cache-fetch-report.json' if root != Path('/content') else FETCH_REPORT
        report_file.write_text(json.dumps(sources, ensure_ascii=False, indent=2), encoding='utf-8')
    except OSError:
        pass
    log('total', engine, start, 'ready' if runtime_ready else 'compile-required')
    return runtime_ready


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('gpu', nargs='?', choices=RUNTIME)
    parser.add_argument('--backup', action='store_true')
    parser.add_argument('--root', default='/content')
    parser.add_argument('--spec', default='')
    parser.add_argument('--check-disk', dest='check_disk', default='')
    parser.add_argument('--target-dir', dest='target_dir', default='')
    parser.add_argument('--headroom-bytes', dest='headroom_bytes', type=int, default=None)
    parser.add_argument('--free-bytes', dest='free_bytes', type=int, default=None)
    parser.add_argument('--hf-token-file', dest='hf_token_file', default='')
    parser.add_argument('--upload-missing', dest='upload_missing', default='')
    parser.add_argument('--upload-archive', dest='upload_archive', default='')
    parser.add_argument('--remote-name', dest='remote_name', default='')
    parser.add_argument('--replace-existing', action='store_true', help='修复同名运行时归档（仅 --upload-archive）')
    parser.add_argument('--report', default='')
    parser.add_argument('--drive-api', dest='drive_api', default='')
    args = parser.parse_args()
    content_root = Path(args.root)
    drive = DRIVE if MOUNT.is_mount() and DRIVE.parent.is_dir() else None

    if args.replace_existing and not args.upload_archive:
        parser.error('--replace-existing 仅适用于 --upload-archive')
    if args.check_disk:
        spec_data = json.loads(Path(args.check_disk).read_text(encoding='utf-8'))
        tdir = Path(args.target_dir) if args.target_dir else (content_root / 'models')
        res = check_disk_space_for_spec(
            spec_data,
            tdir,
            headroom_bytes=args.headroom_bytes,
            free_bytes_override=args.free_bytes,
        )
        print(
            f"DISK_CHECK ok={res['ok']} missing={res['missing_bytes']} "
            f"headroom={res['headroom_bytes']} required={res['required_bytes']} "
            f"free={res['free_bytes']} shortfall={res['shortfall_bytes']}",
            flush=True,
        )
        raise SystemExit(0 if res['ok'] else 28)
    if args.upload_archive:
        if not args.remote_name:
            parser.error('--upload-archive 需要指定 --remote-name')
        raise SystemExit(upload_runtime_archive_to_drive(
            args.upload_archive,
            args.remote_name,
            drive,
            drive_api_path=args.drive_api or None,
            replace_existing=args.replace_existing,
        ))
    if args.upload_missing:
        raise SystemExit(upload_missing_to_drive(
            content_root,
            args.upload_missing,
            drive,
            report_path=args.report or None,
            drive_api_path=args.drive_api or None,
        ))
    if args.spec:
        raise SystemExit(
            0 if restore_from_spec(
                content_root,
                args.spec,
                drive,
                hf_token_path=args.hf_token_file or None,
                drive_api_path=args.drive_api or None,
            ) else 10
        )
    if not args.gpu:
        parser.error('请指定 gpu (g4/a100) 或 --spec / --check-disk / --upload-missing / --upload-archive')
    if args.backup:
        if args.gpu != 'a100':
            parser.error('only a100 supports backup')
        backup_a100(content_root, drive)
        print('A100 backup verified', flush=True)
        raise SystemExit(0)
    raise SystemExit(0 if restore(content_root, args.gpu, drive) else 10)
