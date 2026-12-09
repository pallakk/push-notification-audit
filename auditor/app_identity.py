"""Resolve report labels from recorded application metadata."""


def app_label(value):
    """Return a readable label or None for an unresolved APK resource."""
    if isinstance(value, str):
        value = value.strip()
        if value and not value.startswith("@"):
            return value
    return None


def resolve_app_identity(package, *, name=None, version=None):
    """Use the package verbatim when no human-readable label was recorded."""
    return {"name": app_label(name) or package or "Android",
            "package": package, "version": version or None}


def matching_apk_metadata(run, static):
    """Use static metadata only when it identifies the run's installed APK."""
    sha = (run.get("environment") or {}).get("base_apk_sha256")
    if not static or not sha or static.get("apk_sha256") != sha or static.get("app") != run.get("package"):
        return {}
    return {"app_name": app_label(static.get("app_name")), "app_version": static.get("version")}


def run_app_identity(run, static=None):
    env = run.get("environment") or {}
    apk = matching_apk_metadata(run, static)
    return resolve_app_identity(
        run.get("package"),
        name=app_label(run.get("app_name")) or app_label(env.get("app_name")) or apk.get("app_name"),
        version=run.get("app_version") or env.get("app_version") or apk.get("app_version"),
    )
