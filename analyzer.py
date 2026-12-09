"""Static analyzer: APK in, static.json out.

Finds (1) the app's FCM push handler from the manifest, (2) the payload keys
the app reads (in the handler and in the code it hands the payload to), and
(3) whether that code decrypts anything or makes network calls.

Usage:
    python analyzer.py <apk or split-APK folder> [--out results/] [--only k1,k2] [--set key=value ...]
"""
import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

from androguard.core.apk import APK
from androguard.core.dex import DEX
from loguru import logger
from auditor.app_identity import app_label

logger.remove()  # androguard is very chatty

FCM_ACTION = "com.google.firebase.MESSAGING_EVENT"
LIBRARY_HANDLER = "com.google.firebase.messaging.FirebaseMessagingService"
HANDLER_METHODS = {"onMessageReceived", "onNotificationReceived", "onBackgroundSyncReceived"}

# Calls that read a value by key: Map.get("k"), bundle.getString("k"), json.optString("k"), ...
KEY_GETTERS = re.compile(
    r"(Ljava/util/Map;->(get|getOrDefault|containsKey)"
    r"|Landroid/os/(Base)?Bundle;->(get\w*|containsKey)"
    r"|Lorg/json/JSONObject;->(get\w*|opt\w*|has)"
    r"|Landroid/content/Intent;->get\w*Extra)\("
)
DECRYPT_CALLS = re.compile(r"Ljavax/crypto/Cipher;->(doFinal|init)|decrypt", re.I)
NETWORK_CALLS = re.compile(r"Lokhttp3/|Ljava/net/HttpURLConnection;|Ljava/net/URL;->openConnection|Lretrofit2/")
# Keys FCM itself adds; they say nothing about what the app's server sends.
RESERVED_KEY = re.compile(r"^(from|message_type|collapse_key|google\..*|gcm\..*)$")
LOOKS_LIKE_KEY = re.compile(r"^[A-Za-z_][A-Za-z0-9_.\-]{0,63}$")


def load_apk(path: Path) -> tuple[APK, Path]:
    """Accept a single .apk or a folder of split APKs (uses base.apk)."""
    if path.is_dir():
        base = path / "base.apk"
        if not base.exists():
            sys.exit(f"{path} is a folder but has no base.apk")
        path = base
    return APK(str(path)), path


def find_handlers(apk: APK) -> list[str]:
    """Services that receive FCM pushes, minus Firebase's own default one."""
    handlers = []
    for service in apk.get_services():
        filters = apk.get_intent_filters("service", service) or {}
        if FCM_ACTION in filters.get("action", []) and service != LIBRARY_HANDLER:
            handlers.append(service)
    return handlers


def to_smali(java_name: str) -> str:
    return "L" + java_name.replace(".", "/") + ";"


def family_prefix(handler: str) -> str:
    """Code 'near' the handler: first 3 package parts, e.g. com.discord.notifications."""
    return to_smali(".".join(handler.split(".")[:3]))[:-1]


def regs(arg_text: str) -> list[str]:
    """'v0, v1' or 'v0 ... v3' -> list of registers."""
    m = re.match(r"v(\d+) \.\.\. v(\d+)", arg_text)
    if m:
        return [f"v{i}" for i in range(int(m.group(1)), int(m.group(2)) + 1)]
    return [r.strip() for r in arg_text.split(",") if r.strip().startswith(("v", "p"))]


def dex_excerpt(method, *instructions):
    """Record selected instructions with byte offsets relative to the method."""
    return {
        "class": method.get_class_name(),
        "method": method.get_name(),
        "descriptor": method.get_descriptor(),
        "instructions": list(instructions),
    }


def scan_method(method, *, capture_evidence=True) -> dict:
    """Keys read via getters, plus decrypt / network calls and the classes it calls."""
    out = {"keys": set(), "decrypt": set(), "network": set(), "calls": set(),
           "dex_evidence": {}}
    code = method.get_code()
    if not code:
        return out
    const = {}  # register -> string constant and its original instruction
    for offset, ins in method.get_instructions_idx():
        op, text = ins.get_name(), ins.get_output()
        if op.startswith("const-string"):
            reg, value = text.split(",", 1)
            const[reg.strip()] = (value.strip().strip('"'),
                                  {"offset": offset, "opcode": op, "operands": text})
        elif op.startswith("move-object") and "," in text:
            dst, src = [t.strip() for t in text.split(",")[:2]]
            if src in const:
                const[dst] = const[src]
        elif op.startswith("invoke"):
            args, target = text.rsplit(",", 1) if "," in text else ("", text)
            target = target.strip()
            out["calls"].add(target.split(";->")[0] + ";")
            if KEY_GETTERS.search(target):
                for r in regs(args)[1:]:  # skip the object the method is called on
                    if r in const:
                        key, origin = const[r]
                        out["keys"].add(key)
                        if capture_evidence and key not in out["dex_evidence"]:
                            out["dex_evidence"][key] = dex_excerpt(
                                method, origin, {"offset": offset, "opcode": op, "operands": text}
                            )
            if DECRYPT_CALLS.search(target):
                out["decrypt"].add(target)
            if NETWORK_CALLS.search(target):
                out["network"].add(target)
    return out


def serializer_fields(cls) -> dict:
    """Record the constants used by the serializer candidate heuristic."""
    fields = {}
    for m in cls.get_methods():
        if m.get_name() != "<clinit>" or not m.get_code():
            continue
        for offset, ins in m.get_instructions_idx():
            op = ins.get_name()
            if op.startswith("const-string"):
                text = ins.get_output()
                key = text.split(",", 1)[1].strip().strip('"')
                if key not in fields:
                    fields[key] = dex_excerpt(
                        m, {"offset": offset, "opcode": op, "operands": text}
                    )
    return fields


def planted_value(key: str) -> str:
    """Unique, repeatable marker per key, e.g. PLANT-3fa9."""
    return "PLANT-" + hashlib.sha1(key.encode()).hexdigest()[:4]


def analyze(apk_path: Path, overrides: dict, only: set | None = None) -> dict:
    apk, real_path = load_apk(apk_path)
    handlers = find_handlers(apk)
    result = {
        "app": apk.get_package(),
        "app_name": app_label(apk.get_app_name()),
        "version": apk.get_androidversion_name(),
        "apk_sha256": hashlib.sha256(real_path.read_bytes()).hexdigest(),
        "handler_classes": handlers,
        "keys": [],
        "uses_decryption": False,
        "decryption_evidence": [],
        "network_call_in_handler": False,
        "network_evidence": [],
        "fake_payloads": [],
        "notes": [],
    }
    if not handlers:
        result["notes"].append("No app-specific FCM handler found in the manifest (no FCM, or a custom push system).")
        return result

    handler_smali = {to_smali(h) for h in handlers}
    families = {family_prefix(h) for h in handlers}
    classes = {}
    for dex_bytes in apk.get_all_dex():
        for cls in DEX(dex_bytes).get_classes():
            name = cls.get_name()
            if any(name.startswith(f) for f in families):
                classes[name] = cls

    keys = {}  # key -> first code location and supporting instructions
    decrypt, network, next_hop = set(), set(), set()

    # 1. The handler itself.
    for name in handler_smali & classes.keys():
        for m in classes[name].get_methods():
            found = scan_method(m)
            for k in found["keys"]:
                keys.setdefault(k, (f"{name} {m.get_name()}", found["dex_evidence"][k]))
            network |= found["network"]
            decrypt |= found["decrypt"]
            if m.get_name() in HANDLER_METHODS:
                next_hop |= found["calls"]

    # 2. One hop: the classes the push handler hands the payload to.
    for name in next_hop & classes.keys() - handler_smali:
        for m in classes[name].get_methods():
            found = scan_method(m)
            for k in found["keys"]:
                keys.setdefault(k, (f"{name} {m.get_name()}", found["dex_evidence"][k]))
            network |= found["network"]
            decrypt |= found["decrypt"]

    # 3. Whole family: payload data classes (Kotlin serializers) and any decryption.
    for name, cls in classes.items():
        if name.endswith("$$serializer;"):
            fields = {f: evidence for f, evidence in serializer_fields(cls).items()
                      if f.count(".") < 2}  # drop the class's own name
            # Only data classes that look like a notification payload.
            if any(w in f for f in fields for w in ("content", "message", "body", "title")):
                for f, evidence in fields.items():
                    keys.setdefault(f, (name, evidence))
        for m in cls.get_methods():
            decrypt |= scan_method(m, capture_evidence=False)["decrypt"]

    clean = {k: v for k, v in keys.items() if LOOKS_LIKE_KEY.match(k) and not RESERVED_KEY.match(k) and "/" not in k}
    result["keys"] = [
        {"key": k, "found_in": location, "dex_evidence": evidence}
        for k, (location, evidence) in sorted(clean.items())
    ]
    result["uses_decryption"] = bool(decrypt)
    result["decryption_evidence"] = sorted(decrypt)[:10]
    result["network_call_in_handler"] = bool(network)
    result["network_evidence"] = sorted(network)[:10]

    payload = {k: planted_value(k) for k in clean if not only or k in only}
    payload.update(overrides)  # e.g. --set mode=leaky
    result["fake_payloads"] = [{"data": payload}]
    if decrypt:
        result["notes"].append("Decryption code found: noted only, not proof the payload is protected.")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("apk", type=Path, help=".apk file or a folder of split APKs")
    parser.add_argument("--out", type=Path, default=Path("results"), help="output folder (default: results/)")
    parser.add_argument("--set", action="append", default=[], metavar="KEY=VALUE",
                        help="fix a key's value in the fake payload, e.g. --set type=MESSAGE_CREATE")
    parser.add_argument("--only", default="", metavar="KEY,KEY",
                        help="put only these keys in the fake payload, e.g. --only text,sender")
    args = parser.parse_args()

    overrides = dict(s.split("=", 1) for s in args.set)
    only = {k.strip() for k in args.only.split(",") if k.strip()} or None
    result = analyze(args.apk, overrides, only)
    out_dir = args.out / result["app"]
    out_dir.mkdir(parents=True, exist_ok=True)
    out_file = out_dir / "static.json"
    out_file.write_text(json.dumps(result, indent=2))
    print(f"{result['app']} {result['version']}: {len(result['keys'])} keys, "
          f"decryption={result['uses_decryption']}, network={result['network_call_in_handler']} -> {out_file}")


if __name__ == "__main__":
    main()
