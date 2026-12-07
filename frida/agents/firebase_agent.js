import Java from 'frida-java-bridge';

Java.perform(function () {
    const FirebaseService = Java.use(
        "com.google.firebase.messaging.FirebaseMessagingService"
    );

    const handleIntent = FirebaseService.handleIntent.overload(
        "android.content.Intent"
    );

    // Suppress secondary observations caused by our own
    // instrumentation, rather than by application code.
    const activeThreads = new Set();

    // Bound secondary logging within each script session.
    const seen = new Set();
    const MAX_CANDIDATES = 100;
    const MAX_KEYS = 128;
    const MAX_VALUE_LENGTH = 4096;

    let limitReported = false;
    let errorReported = false;

    handleIntent.implementation = function (intent) {
        const tid = Process.getCurrentThreadId();
        const alreadyActive = activeThreads.has(tid);

        activeThreads.add(tid);

        try {
            const action = intent.getAction();
            const extras = intent.getExtras();
            const payload = {};

            if (extras !== null) {
                const keys = extras.keySet().toArray();

                for (let i = 0; i < keys.length; i++) {
                    const key = String(keys[i]);
                    const value = extras.get(key);

                    payload[key] =
                        value === null ? null : String(value);
                }
            }

            console.log(
                "[FRIDA FCM SDK] " +
                JSON.stringify({
                    action: action === null
                        ? null
                        : String(action),
                    extras: payload
                })
            );

        } catch (error) {
            console.log("[FRIDA SDK ERROR] " + error);

        } finally {
            if (!alreadyActive) {
                activeThreads.delete(tid);
            }
        }

        return handleIntent.call(this, intent);
    };

    // Secondary instrumentation is deliberately optional.
    try {
        const BaseBundle = Java.use("android.os.BaseBundle");
        const keySet = BaseBundle.keySet.overload();

        keySet.implementation = function () {
            const keys = keySet.call(this);
            const tid = Process.getCurrentThreadId();

            if (activeThreads.has(tid) || keys === null) {
                return keys;
            }

            activeThreads.add(tid);

            try {
                const size = keys.size();

                if (size < 2 || size > MAX_KEYS) {
                    return keys;
                }

                // A generic application message_id is not
                // sufficient evidence of an FCM-like bundle.
                if (!keys.contains("google.message_id")) {
                    return keys;
                }

                const routingEvidence =
                    keys.contains("from") ||
                    keys.contains("google.sent_time") ||
                    keys.contains("google.ttl") ||
                    keys.contains("google.delivered_priority");

                if (!routingEvidence) {
                    return keys;
                }

                const messageId = this.get("google.message_id");

                if (messageId === null ||
                    String(messageId).length === 0) {
                    return keys;
                }

                if (seen.size >= MAX_CANDIDATES) {
                    if (!limitReported) {
                        console.log("[FRIDA BUNDLE LIMIT]");
                        limitReported = true;
                    }

                    return keys;
                }

                const names = keys.toArray();
                const payload = Object.create(null);

                let truncated = false;

                for (let i = 0; i < names.length; i++) {
                    const name = String(names[i]);
                    const value = this.get(name);

                    if (value === null) {
                        payload[name] = null;
                        continue;
                    }

                    const text = String(value);

                    if (text.length > MAX_VALUE_LENGTH) {
                        truncated = true;
                    }

                    payload[name] = text.slice(
                        0, MAX_VALUE_LENGTH
                    );
                }

                // Deduplicate identical snapshots within this
                // attachment. Changed values remain observable.
                const signature = JSON.stringify(
                    Object.keys(payload)
                        .sort()
                        .map(key => [key, payload[key]])
                );

                if (seen.has(signature)) {
                    return keys;
                }

                seen.add(signature);

                console.log(
                    "[FRIDA FCM BUNDLE] " +
                    JSON.stringify({
                        extras: payload,
                        truncated: truncated,
                        evidence_type: "candidate_bundle"
                    })
                );

            } catch (error) {
                if (!errorReported) {
                    console.log(
                        "[FRIDA BUNDLE ERROR] " + error
                    );

                    errorReported = true;
                }

            } finally {
                activeThreads.delete(tid);
            }

            return keys;
        };

        console.log("[FRIDA BUNDLE READY]");

    } catch (error) {
        console.log("[FRIDA BUNDLE UNAVAILABLE] " + error);
    }

    console.log("FCM SDK handleIntent hook installed!");
});
