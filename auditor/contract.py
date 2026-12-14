"""Defines what a run.json file holds and how markers look."""

import re
import uuid
import secrets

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


BODY_MESSAGES = (
    "The purple penguin stole my pancakes.",
    "A suspicious duck has entered the chat.",
    "My dragon ate my homework.",
    "The moon owes me five dollars.",
    "Emergency meeting at the waffle factory."
)

SENDER_NAMES = (
    "Captain Pancakes",
    "Professor Penguin",
    "Agent Waffle",
    "Doctor Duck"
)


def new_marker(category):
    """Generate a readable, independently identifiable test value."""

    if category not in VALID_CATEGORIES:
        raise ValueError("Invalid marker category")

    prefix = "BODY" if category == "content" else "META"

    phrase = secrets.choice(
        BODY_MESSAGES if category == "content"
        else SENDER_NAMES
    )

    identifier = uuid.uuid4().hex[:16].upper()

    return f"{phrase} [AUDIT-{prefix}-{identifier}]"


def valid_marker(value, category):
    """Accept current markers and historical v3 evidence."""

    if (
        not isinstance(value, str)
        or category not in VALID_CATEGORIES
    ):
        return False

    prefix = "BODY" if category == "content" else "META"

    if re.fullmatch(
        rf"FCM_AUDIT_{prefix}_[A-F0-9]{{16}}", value
    ):
        return True

    phrases = (
        BODY_MESSAGES if category == "content"
        else SENDER_NAMES
    )

    return any(
        re.fullmatch(
            re.escape(phrase)
            + rf" \[AUDIT-{prefix}-[A-F0-9]{{16}}\]",
            value
        )
        for phrase in phrases
    )


def build_evidence_plan(delivery_mode="live", fields=None):
    """Create an experiment plan, not proof of successful delivery."""
    if delivery_mode not in VALID_DELIVERY_MODES:
        raise ValueError("Invalid delivery mode")

    fields = validate_marker_fields(DEFAULT_FIELDS) if fields is None else (
        validate_marker_fields(fields) if fields else {}
    )

    planted = {}

    for name, category in fields.items():
        planted[name] = {
            "value": new_marker(category),
            "category": category,
            "placement_status": "planned"
        }

    primary = planted.get("message_body", {}).get("value")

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
