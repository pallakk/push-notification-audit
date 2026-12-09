import Java from 'frida-java-bridge';

const INTENT = 'android.content.Intent';
const FIREBASE_SERVICE = 'com.google.firebase.messaging.FirebaseMessagingService';
const REMOTE_MESSAGE = 'com.google.firebase.messaging.RemoteMessage';
const SDK_PREFIX = '[FRIDA FCM SDK] ';
const STATUS_PREFIX = '[FRIDA HOOK STATUS] ';
const activeThreads = new Set();
const emitted = new Map();
const MAX_CANDIDATES = 100;
const MAX_KEYS = 128;
const MAX_VALUE_LENGTH = 4096;
let candidateCount = 0;
let limitReported = false;

function status(record) {
    console.log(STATUS_PREFIX + JSON.stringify(record));
}

function classFactories() {
    const factories = [Java.classFactory];
    try {
        Java.enumerateClassLoadersSync().forEach(loader => {
            try { factories.push(Java.ClassFactory.get(loader)); } catch (_) {}
        });
    } catch (_) {}
    return factories;
}

function useClass(className, factories) {
    for (let i = 0; i < factories.length; i++) {
        try { return factories[i].use(className); } catch (_) {}
    }
    return null;
}

function atOperation(operation, read) {
    try {
        return read();
    } catch (cause) {
        const error = new Error(String(cause));
        error.operation = operation;
        throw error;
    }
}

function objectMap(value) {
    const out = Object.create(null);
    if (value === null) return out;
    const entryClass = atOperation('resolve_map_entry_type', () => Java.use('java.util.Map$Entry'));
    const entries = atOperation('open_map_iterator', () => value.entrySet().iterator());
    while (atOperation('check_map_iterator', () => entries.hasNext())) {
        // Iterator.next() returns java.lang.Object after type erasure.
        const entry = atOperation('cast_map_entry', () => Java.cast(entries.next(), entryClass));
        atOperation('read_map_entry', () => {
            out[String(entry.getKey())] = String(entry.getValue());
        });
    }
    return out;
}

function bundleMap(bundle) {
    const result = Object.create(null);
    if (bundle === null) return result;
    const names = bundle.keySet().toArray();
    for (let i = 0; i < names.length && i < MAX_KEYS; i++) {
        const key = String(names[i]);
        const value = bundle.get(key);
        result[key] = value === null ? null : String(value).slice(0, MAX_VALUE_LENGTH);
    }
    return result;
}

function intentPayload(intent) {
    const extras = intent.getExtras();
    const payload = { action: intent.getAction() === null ? null : String(intent.getAction()), extras: {} };
    if (extras !== null) {
        const keys = extras.keySet().toArray();
        for (let i = 0; i < keys.length && i < MAX_KEYS; i++) {
            const key = String(keys[i]);
            const value = extras.get(key);
            payload.extras[key] = value === null ? null : String(value).slice(0, MAX_VALUE_LENGTH);
        }
        payload.truncated = keys.length > MAX_KEYS;
    }
    return payload;
}

function callbackPayload(message) {
    let extras;
    try {
        extras = objectMap(atOperation('read_remote_message_data', () => message.getData()));
    } catch (dataError) {
        // Minified Firebase distributions may obfuscate RemoteMessage's
        // data accessor. Reflection returns Object even for a Bundle field.
        try {
            const field = atOperation('find_remote_message_bundle', () => {
                const fields = Array.from(message.getClass().getDeclaredFields());
                const bundleField = fields.find(f => String(f.getType().getName()) === 'android.os.Bundle');
                if (!bundleField) throw new Error('No declared Bundle field');
                return bundleField;
            });
            const raw = atOperation('read_remote_message_bundle', () => {
                field.setAccessible(true);
                return field.get(message);
            });
            const bundle = atOperation('cast_remote_message_bundle',
                () => raw === null ? null : Java.cast(raw, Java.use('android.os.Bundle')));
            extras = atOperation('read_bundle_entries', () => bundleMap(bundle));
        } catch (bundleError) {
            bundleError.data_operation = dataError.operation;
            bundleError.data_error = dataError.message;
            throw bundleError;
        }
    }
    const payload = { action: null, extras };
    try {
        const messageId = message.getMessageId();
        if (messageId !== null && messageId !== undefined) payload.message_id = String(messageId);
    } catch (_) {}
    if (!payload.message_id && extras['google.message_id']) {
        payload.message_id = String(extras['google.message_id']);
    }
    try { payload.from = String(message.getFrom()); } catch (_) {}
    return payload;
}

function capture(payload, boundary, source) {
    const now = Date.now();
    const messageId = payload.message_id ||
        (payload.extras && payload.extras['google.message_id']);
    const identity = messageId ? 'message:' + messageId : JSON.stringify(payload.extras || payload);
    const signature = identity + ':' + Math.floor(now / 500);
    const prior = emitted.get(signature);
    if (prior) {
        if (prior.rank < boundary.rank) {
            prior.payload = payload;
            prior.boundary = boundary.name;
            prior.source = source;
            prior.rank = boundary.rank;
        }
        return;
    }
    const captureRecord = { payload, boundary: boundary.name, source, rank: boundary.rank };
    emitted.set(signature, captureRecord);
    setTimeout(function () {
        const current = emitted.get(signature);
        if (current !== captureRecord) return;
        emitted.delete(signature);
        console.log(SDK_PREFIX + JSON.stringify({
            action: current.payload.action,
            extras: current.payload.extras,
            truncated: current.payload.truncated === true,
            instrumentation_source: current.source,
            instrumentation_boundary: current.boundary,
            message_id: current.payload.message_id || null,
            from: current.payload.from || null
        }));
    }, 75);
}

function installHook(className, methodName, argumentType, boundary, factories, extractor, disabledHooks) {
    const record = { class_name: className, method_name: methodName, argument_type: argumentType, boundary };
    const hookKey = [className, methodName, argumentType].join('|');
    if (disabledHooks.has(hookKey)) {
        status({ ...record, status: 'unavailable', reason: 'cached_deterministic_incompatibility' });
        return false;
    }
    status({ ...record, status: 'attempted' });
    const target = useClass(className, factories);
    if (target === null || !target[methodName]) {
        status({ ...record, status: 'unavailable', reason: target === null ? 'class_unavailable' : 'method_unavailable' });
        return false;
    }
    let matches;
    try {
        matches = target[methodName].overloads.filter(overload =>
            overload.argumentTypes.length === 1 &&
            overload.argumentTypes[0].className === argumentType);
    } catch (error) {
        status({ ...record, status: 'unavailable', reason: 'overload_discovery_failed', detail: String(error) });
        return false;
    }
    if (!matches.length) {
        status({ ...record, status: 'unavailable', reason: 'signature_unavailable' });
        return false;
    }
    matches.forEach(overload => {
        overload.implementation = function (argument) {
            const tid = Process.getCurrentThreadId();
            const nested = activeThreads.has(tid);
            if (!nested) activeThreads.add(tid);
            let operation = 'extract_payload';
            try {
                const payload = extractor(argument);
                operation = 'queue_payload_capture';
                capture(payload, { name: boundary, rank: boundary === 'firebase_sdk_handle_intent' ? 3 : 2 },
                    boundary === 'firebase_sdk_handle_intent' ? boundary : 'firebase_sdk_on_message_received');
            } catch (error) {
                status({ ...record, status: 'runtime_error', operation: error.operation || operation,
                    detail: String(error), data_operation: error.data_operation, data_error: error.data_error });
            } finally {
                if (!nested) activeThreads.delete(tid);
            }
            return overload.call(this, argument);
        };
    });
    status({ ...record, status: 'installed', overload_count: matches.length });
    return true;
}

function installBundleHook() {
    const record = { class_name: 'android.os.BaseBundle', method_name: 'keySet', boundary: 'secondary_bundle' };
    status({ ...record, status: 'attempted' });
    try {
        const BaseBundle = Java.use('android.os.BaseBundle');
        const keySet = BaseBundle.keySet.overload();
        const seen = new Set();
        keySet.implementation = function () {
            const keys = keySet.call(this);
            const tid = Process.getCurrentThreadId();
            if (activeThreads.has(tid) || keys === null) return keys;
            activeThreads.add(tid);
            try {
                const size = keys.size();
                if (size < 2 || size > MAX_KEYS || !keys.contains('google.message_id')) return keys;
                if (!(keys.contains('from') || keys.contains('google.sent_time') ||
                    keys.contains('google.ttl') || keys.contains('google.delivered_priority'))) return keys;
                const messageId = this.get('google.message_id');
                if (messageId === null || String(messageId).length === 0) return keys;
                if (candidateCount >= MAX_CANDIDATES) {
                    if (!limitReported) { console.log('[FRIDA BUNDLE LIMIT]'); limitReported = true; }
                    return keys;
                }
                const payload = Object.create(null);
                let truncated = false;
                keys.toArray().forEach(item => {
                    const name = String(item);
                    const value = this.get(name);
                    const text = value === null ? null : String(value);
                    if (text !== null && text.length > MAX_VALUE_LENGTH) truncated = true;
                    payload[name] = text === null ? null : text.slice(0, MAX_VALUE_LENGTH);
                });
                const signature = JSON.stringify(Object.keys(payload).sort().map(key => [key, payload[key]]));
                if (seen.has(signature)) return keys;
                seen.add(signature);
                candidateCount++;
                console.log('[FRIDA FCM BUNDLE] ' + JSON.stringify({ extras: payload, truncated, evidence_type: 'candidate_bundle' }));
            } catch (error) {
                console.log('[FRIDA BUNDLE ERROR] ' + error);
            } finally {
                activeThreads.delete(tid);
            }
            return keys;
        };
        status({ ...record, status: 'installed', overload_count: 1 });
        console.log('[FRIDA BUNDLE READY]');
        return true;
    } catch (error) {
        status({ ...record, status: 'unavailable', reason: 'installation_failed', detail: String(error) });
        return false;
    }
}

function sdkCallbackSignatureExists(methodName, argumentType, factories) {
    const base = useClass(FIREBASE_SERVICE, factories);
    if (!base || !base[methodName]) return false;
    try {
        return base[methodName].overloads.some(overload =>
            overload.argumentTypes.length === 1 &&
            overload.argumentTypes[0].className === argumentType);
    } catch (_) {
        return false;
    }
}

function isRemoteMessageShape(messageType) {
    if (!messageType) return false;
    if (messageType.getData) return true;
    try {
        const fields = messageType.class.getDeclaredFields();
        for (let i = 0; i < fields.length; i++) {
            if (String(fields[i].getType().getName()) === 'android.os.Bundle') return true;
        }
    } catch (_) {}
    return false;
}

function initializeHooks(staticHandlerClasses, disabledHooks) {
    const factories = classFactories();
    const attempts = [];
    const baseMissingKey = [FIREBASE_SERVICE, '*', '*'].join('|');
    const base = disabledHooks.has(baseMissingKey) ? null : useClass(FIREBASE_SERVICE, factories);
    if (base) {
        attempts.push(installHook(FIREBASE_SERVICE, 'handleIntent', INTENT,
            'firebase_sdk_handle_intent', factories, intentPayload, disabledHooks));
        attempts.push(installHook(FIREBASE_SERVICE, 'onMessageReceived', REMOTE_MESSAGE,
            'firebase_sdk_on_message_received', factories, callbackPayload, disabledHooks));
    } else {
        status({ class_name: FIREBASE_SERVICE, method_name: '*', status: 'unavailable',
            reason: disabledHooks.has(baseMissingKey) ? 'cached_deterministic_incompatibility' : 'class_unavailable' });
    }

    // A manifest service can override the standard callback. Its parameter
    // may be obfuscated, so accept only a one-argument type exposing the
    // Firebase RemoteMessage getData() contract. Never guess at Intent methods.
    staticHandlerClasses.forEach(className => {
        const service = useClass(className, factories);
        if (!service) {
            status({ class_name: className, method_name: '*', status: 'unavailable', reason: 'class_unavailable' });
            return;
        }
        try {
            const methods = service.class.getDeclaredMethods();
            for (let i = 0; i < methods.length; i++) {
                const method = methods[i];
                const parameters = method.getParameterTypes();
                if (parameters.length !== 1) continue;
                const parameterType = String(parameters[0].getName());
                const messageType = useClass(parameterType, factories);
                const methodName = String(method.getName());
                if (!isRemoteMessageShape(messageType) ||
                    !sdkCallbackSignatureExists(methodName, parameterType, factories)) continue;
                attempts.push(installHook(className, methodName, parameterType,
                    'application_fcm_callback', factories, callbackPayload, disabledHooks));
            }
        } catch (error) {
            status({ class_name: className, method_name: '*', status: 'unavailable', reason: 'method_discovery_failed', detail: String(error) });
        }
    });

    const installedSecondary = installBundleHook();
    const installedPrimary = attempts.some(Boolean);
    const ready = installedPrimary || installedSecondary;
    status({ status: ready ? 'initialized' : 'initialization_failed',
        primary_hook_available: installedPrimary, secondary_hook_attempted: true,
        secondary_hook_available: installedSecondary,
        note: installedPrimary ? null : 'Secondary Bundle evidence does not establish the Firebase SDK boundary.' });
    console.log(ready ? '[FRIDA INSTRUMENTATION READY]' : '[FRIDA SDK ERROR] No supported hooks were installed');
}

let configured = false;
rpc.exports = {
    configure(staticHandlerClasses, disabledHookKeys) {
        if (configured) throw new Error('Firebase agent is already configured');
        if (!Array.isArray(staticHandlerClasses) || !staticHandlerClasses.every(value => typeof value === 'string') ||
            !Array.isArray(disabledHookKeys) || !disabledHookKeys.every(value => typeof value === 'string')) {
            throw new TypeError('Expected arrays of static handler classes and disabled hook keys');
        }
        configured = true;
        const disabledHooks = new Set(disabledHookKeys);
        // Acknowledge the RPC without waiting for the app class loader.
        // Readiness comes from the hook installation result.
        setImmediate(() => {
            try {
                Java.perform(() => {
                    try {
                        initializeHooks(staticHandlerClasses, disabledHooks);
                    } catch (error) {
                        console.log('[FRIDA SDK ERROR] Hook initialization failed: ' + error);
                    }
                });
            } catch (error) {
                console.log('[FRIDA SDK ERROR] Java initialization failed: ' + error);
            }
        });
    }
};
