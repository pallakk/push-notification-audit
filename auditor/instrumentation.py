"""Evidence-boundary checks for adaptive Frida instrumentation."""

RECEIVE_ACTIONS = {
    "com.google.android.c2dm.intent.RECEIVE",
    "com.google.firebase.messaging.RECEIVE_DIRECT_BOOT",
}


PRIMARY_FCM_SOURCES = {
    "firebase_sdk_handle_intent",
    "firebase_sdk_on_message_received",
}


def is_primary_firebase_observation(source, payload):
    """Accept only validated Firebase entry points as primary observations.

    The standard callback is accepted only when Frida verified its
    RemoteMessage-shaped argument and preserved the SDK message ID separately
    from application data. Generic app methods and Bundle snapshots remain
    secondary evidence.
    """
    if not isinstance(payload, dict) or not isinstance(payload.get("extras"), dict):
        return False
    if source == "firebase_sdk_handle_intent":
        return payload.get("action") in RECEIVE_ACTIONS
    return (
        source == "firebase_sdk_on_message_received"
        and payload.get("instrumentation_boundary") in {
            "firebase_sdk_on_message_received",
            "application_fcm_callback",
        }
        and isinstance(payload.get("message_id"), str)
        and bool(payload["message_id"])
    )
