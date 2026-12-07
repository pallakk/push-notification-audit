"""Versioned experiment evidence contract."""

import re
import uuid

SCHEMA_VERSION = 3

VALID_CATEGORIES = {"content", "metadata"}
VALID_DELIVERY_MODES = {"live", "synthetic"}

DEFAULT_FIELDS = {
    "message_body": "content"
}


def validate_marker_fields(fields):
    """Validate the requested sensitive fields."""
    if not isinstance(fields, dict) or not fields:
        raise ValueError("marker_fields must be a nonempty object")

    for name, category in fields.items():
        if not isinstance(name, str) or not re.fullmatch(
            r"[A-Za-z_][A-Za-z0-9_]{0,63}", name
        ):
            raise ValueError(f"Invalid marker field: {name!r}")

        if not isinstance(category, str) or category not in VALID_CATEGORIES:
            raise ValueError(f"Invalid category for {name}: {category!r}")

    if fields.get("message_body") != "content":
        raise ValueError("message_body must be a content field")

    return dict(fields)


def new_marker(category):
    """Generate a distinct marker for one experimental field."""
    if category not in VALID_CATEGORIES:
        raise ValueError("Invalid marker category")

    prefix = "BODY" if category == "content" else "META"

    return f"FCM_AUDIT_{prefix}_{uuid.uuid4().hex[:16].upper()}"


def build_evidence_plan(delivery_mode="live", fields=None):
    """Create an experiment plan, not proof of successful delivery."""
    if delivery_mode not in VALID_DELIVERY_MODES:
        raise ValueError("Invalid delivery mode")

    fields = validate_marker_fields(
        DEFAULT_FIELDS if fields is None else fields
    )

    planted = {}

    for name, category in fields.items():
        planted[name] = {
            "value": new_marker(category),
            "category": category,
            "placement_status": "planned"
        }

    primary = planted["message_body"]["value"]

    return {
        "schema_version": SCHEMA_VERSION,
        "delivery_mode": delivery_mode,

        # Compatibility aliases for older collection code.
        "marker": primary,
        "planted_value": primary,

        "planted_values": planted,

        "trigger": {
            "status": "pending",
            "confirmed_at": None,
            "method": None,
            "message_id": None
        }
    }
