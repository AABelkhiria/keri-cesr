"""Generates and checks ESSR payload vectors from the pinned keripy, since signify-ts has none.

Run from the repository root:

    uv sync --locked --project tools/reference-vectors
    DYLD_LIBRARY_PATH=/opt/homebrew/lib uv run --locked --project tools/reference-vectors \\
        python tools/reference-vectors/cesr_essr_keripy.py --write   # or --check

Sealed boxes use a fresh ephemeral key, so the recorded box is kept while it still opens to the
same plaintext.
"""

import json
import pathlib
import sys

import pysodium
from keri import kering
from keri.core import eventing
from keri.core.coring import Bexter, MtrDex, Tagger, Texter
from keri.core.counting import Codens, Counter
from keri.core.signing import Signer

from reference import REFERENCE_SHA, REFERENCE_VERSION

GENERATED_ON = "2026-12-13"
FIXTURE = (
    pathlib.Path(__file__).resolve().parents[2] / "fixtures" / "cesr-essr" / "v1.json"
)

RECIPIENT_SEED = bytes(range(100, 132))
SENDER = "EIflL4H4134zYoRM6ls6Q086RLC_BhfNFh5uk-WxvhsL"
DATETIME = "2021-01-01T00:00:00.000000+00:00"


def counter_case(name, count):
    ctr = Counter(getattr(Codens, name), count=count, gvrsn=kering.Vrsn_1_0)
    return {
        "name": name,
        "code": ctr.code,
        "count": count,
        "qb64": ctr.qb64,
        "qb2_hex": ctr.qb2.hex(),
    }


def counter_size(name):
    code = Counter(getattr(Codens, name), count=1, gvrsn=kering.Vrsn_1_0).code
    sizes = Counter.Sizes[1][0][code]
    return {
        "code": code,
        "hard_size": sizes.hs,
        "soft_size": sizes.ss,
        "full_size": sizes.fs,
    }


def texter_case(raw, code=MtrDex.Bytes_L0):
    texter = Texter(raw=raw, code=code)
    return {
        "raw_hex": raw.hex(),
        "code": texter.code,
        "qb64": texter.qb64,
        "qb2_hex": texter.qb2.hex(),
    }


def tag_case(tag):
    tagger = Tagger(tag=tag)
    return {
        "type": tag,
        "code": tagger.code,
        "qb64": tagger.qb64,
        "qb2_hex": tagger.qb2.hex(),
    }


def sealed_case(previous, check):
    """Seals keripy's forwarded-message layout, keeping the recorded box if it still opens."""
    signer = Signer(raw=RECIPIENT_SEED, transferable=True)
    message = eventing.query(route="logs", query={"i": SENDER}, stamp=DATETIME).raw
    plaintext = (
        Tagger(tag="SCS").qb64b + SENDER.encode() + Bexter(bext="").qb64b + message
    )
    public = pysodium.crypto_sign_pk_to_box_pk(signer.verfer.raw)
    secret = pysodium.crypto_sign_sk_to_box_sk(RECIPIENT_SEED + signer.verfer.raw)
    sealed = bytes.fromhex(previous["sealed_hex"]) if previous else b""
    try:
        opened = pysodium.crypto_box_seal_open(sealed, public, secret)
    except ValueError:
        opened = None
    if opened != plaintext:
        if check:
            raise SystemExit("recorded sealed box does not open to the plaintext")
        sealed = pysodium.crypto_box_seal(plaintext, public)
    return {
        "recipient_seed_hex": RECIPIENT_SEED.hex(),
        "recipient_verifier": signer.verfer.qb64,
        "plaintext": plaintext.decode(),
        "sealed_hex": sealed.hex(),
    }


def build(previous, check):
    return {
        "schema_version": 1,
        "upstream": "https://github.com/WebOfTrust/keripy.git",
        "reference_sha": REFERENCE_SHA,
        "reference_version": REFERENCE_VERSION,
        "generated_on": GENERATED_ON,
        "sources": [
            "src/keri/core/counting.py",
            "src/keri/core/coring.py",
            "src/keri/app/forwarding.py",
        ],
        "counter_sizes": [
            counter_size("ESSRPayloadGroup"),
            counter_size("BigESSRPayloadGroup"),
        ],
        "counters": [
            counter_case("ESSRPayloadGroup", 1),
            counter_case("ESSRPayloadGroup", 4095),
            counter_case("BigESSRPayloadGroup", 1),
            counter_case("BigESSRPayloadGroup", 1024),
        ],
        "texters": [texter_case(bytes(range(length))) for length in range(7)]
        + [
            texter_case(bytes(range(length)), MtrDex.Bytes_Big_L0)
            for length in range(4)
        ]
        + [texter_case(b"\xff" * 48)],
        "tags": [tag_case(tag) for tag in ("HOP", "RFI", "RFA", "RFD", "SCS")],
        "sealed": sealed_case(previous, check),
    }


def main():
    check = "--check" in sys.argv
    previous = (
        json.loads(FIXTURE.read_text(encoding="utf-8"))["sealed"]
        if FIXTURE.exists()
        else None
    )
    rendered = json.dumps(build(previous, check), indent=2, ensure_ascii=False) + "\n"
    if check:
        if FIXTURE.read_text(encoding="utf-8") != rendered:
            raise SystemExit("cesr-essr fixture is stale; run with --write")
    elif "--write" in sys.argv:
        FIXTURE.parent.mkdir(parents=True, exist_ok=True)
        FIXTURE.write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)


if __name__ == "__main__":
    main()
