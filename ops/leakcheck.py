"""Are secrets or masked values in the logs or in the image? Prints counts only, never a value.

python -m ops.leakcheck logs    all container logs + logs/alerts.log, against every .env
                                secret, every secret file and every value in the vault
python -m ops.leakcheck image   every layer of the app image, against the .env secrets and
                                secret files, plus files that must never be in an image
"""

import io
import json
import subprocess
import sys
import tarfile
from pathlib import PurePosixPath

from ops.alerts import ALERTS, ROOT
from ops.backup import SECRETS, compose, pg
from services.masker.vault import VaultCipher, load_key

IMAGE = "invoice-clerk/app:dev"
MIN_SECRET = 12
MIN_VALUE = 8  # shorter values (initials, short names) match ordinary words
FORBIDDEN_NAMES = {".env", "vault_key", "backup_key", "console_users"}


def parse_env(text: str) -> dict[str, str]:
    """Secret-looking settings of a .env file: long values of *PASSWORD, *TOKEN*, *KEY*."""
    out = {}
    for line in text.splitlines():
        name, sep, value = line.partition("=")
        if sep and not name.startswith("#"):
            value = value.strip().strip("\"'")
            if len(value) >= MIN_SECRET and any(w in name for w in ("PASSWORD", "TOKEN", "KEY")):
                out[name.strip()] = value
    return out


def file_secrets(text: str) -> list[str]:
    """Long words of a secret file. Comment lines (the header of console_users) are not secret."""
    lines = [x for x in text.splitlines() if not x.lstrip().startswith("#")]
    return [w for x in lines for w in x.split() if len(w) >= MIN_SECRET]


def own_secrets() -> list[bytes]:
    found = list(parse_env((ROOT / ".env").read_text()).values())
    for f in sorted(SECRETS.iterdir()):
        found += file_secrets(f.read_text())
    return [s.encode() for s in found]


def vault_values() -> list[bytes]:
    cipher = VaultCipher(load_key(SECRETS / "vault_key"))
    query = (
        "SELECT json_build_array(job_id, token, kind, encode(nonce,'hex'), "
        "encode(ciphertext,'hex')) FROM vault_entries"
    )
    rows = pg(f'psql -X -U "$POSTGRES_USER" -d vault -Atc "{query}"').decode().splitlines()
    values = set()
    for row in rows:
        job, token, kind, nonce, ct = json.loads(row)
        values.add(cipher.open(job, token, kind, bytes.fromhex(nonce), bytes.fromhex(ct)))
    return [v.encode() for v in values if len(v) >= MIN_VALUE]


def hits(haystack: bytes, needles: list[bytes]) -> int:
    return sum(1 for n in set(needles) if n in haystack)


def bad_names(paths: list[str]) -> list[str]:
    return [p for p in paths if PurePosixPath(p).name in FORBIDDEN_NAMES]


def check_logs() -> int:
    secrets_, values = own_secrets(), vault_values()
    logs = compose("logs", "--no-color")
    if ALERTS.exists():
        logs += ALERTS.read_bytes()
    n_secret, n_value = hits(logs, secrets_), hits(logs, values)
    print(
        f"logs: {len(logs.splitlines())} lines; {len(secrets_)} secrets: {n_secret} found; "
        f"{len(values)} masked values: {n_value} found"
    )
    return int(bool(n_secret or n_value))


def check_image() -> int:
    needles = own_secrets()
    saved = subprocess.run(  # noqa: S603  # fixed command
        ["docker", "save", IMAGE],  # noqa: S607
        check=True, capture_output=True, timeout=600,
    ).stdout  # fmt: skip
    layers = files = found = 0
    forbidden: list[str] = []
    with tarfile.open(fileobj=io.BytesIO(saved)) as outer:
        for member in outer.getmembers():
            f = outer.extractfile(member)
            if f is None:
                continue
            blob = f.read()
            try:
                layer = tarfile.open(fileobj=io.BytesIO(blob))  # noqa: SIM115  # `with` below
            except tarfile.ReadError:  # JSON config and manifests: ENV and build history
                found += hits(blob, needles)
                continue
            layers += 1
            with layer:
                names = layer.getnames()
                forbidden += bad_names(names)
                for m in layer.getmembers():
                    inner = layer.extractfile(m) if m.isfile() else None
                    if inner is not None:
                        files += 1
                        found += hits(inner.read(), needles)
    print(
        f"image: {layers} layers, {files} files; {len(needles)} secrets: {found} found; "
        f"forbidden files: {len(forbidden)} {forbidden[:5]}"
    )
    return int(bool(found or forbidden or layers == 0))


def main(argv: list[str]) -> int:
    modes = {"logs": check_logs, "image": check_image}
    if len(argv) != 2 or argv[1] not in modes:
        print("usage: python -m ops.leakcheck logs|image")
        return 2
    return modes[argv[1]]()


if __name__ == "__main__":
    sys.exit(main(sys.argv))
