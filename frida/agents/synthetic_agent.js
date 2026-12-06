import Java from 'frida-java-bridge';

rpc.exports = {
    inject(marker, senderMarker = 'SyntheticAudit', variant = 'plaintext',
        messageId = 'synthetic-' + Date.now()) {
        return new Promise((resolve, reject) => {
            Java.perform(() => {
                try {
                    const app = Java.use(
                        'android.app.ActivityThread'
                    ).currentApplication();

                    const pkg = String(app.getPackageName());

                    if (pkg !== 'com.sfgg.pushtest') {
                        throw new Error(
                            'Initial synthetic test restricted to our controlled app'
                        );
                    }

                    const Intent = Java.use('android.content.Intent');
                    const Firebase = Java.use(
                        'com.google.firebase.messaging.FirebaseMessagingService'
                    );
                    const handler = Firebase.handleIntent.overload(
                        'android.content.Intent'
                    );

                    let finished = false;
                    let connection = null;
                    let bound = false;

                    function finish(error, result) {
                        if (finished) return;
                        finished = true;

                        if (bound && connection !== null) {
                            try {
                                app.unbindService(connection);
                            } catch (_) {}
                        }

                        if (error) reject(new Error(String(error)));
                        else resolve(result);
                    }

                    console.log('[DEBUG] Registering service connection');
                    const Connection = Java.registerClass({
                        name: 'com.sfgg.audit.SyntheticConnection',
                        implements: [
                            Java.use('android.content.ServiceConnection')
                        ],
                        methods: {
                            onServiceConnected(name, binder) {
                                console.log('[DEBUG] Service connected');
                                let service = null;

                                Java.choose(
                                    'com.sfgg.pushtest.PushService',
                                    {
                                        onMatch(instance) {
                                            service = Java.retain(instance);
                                            return 'stop';
                                        },
                                        onComplete() {
                                            try {
                                                if (service === null) {
                                                    throw new Error(
                                                        'No live service instance'
                                                    );
                                                }

                                                const intent = Intent.$new(
                                                    'com.google.android.c2dm.intent.RECEIVE'
                                                );

                                                const put = intent.putExtra.overload(
                                                    'java.lang.String',
                                                    'java.lang.String'
                                                );

                                                put.call(intent, 'sender', senderMarker);
                                                if (variant === 'plaintext') {
                                                    put.call(intent, 'text', marker);
                                                } else if (variant !== 'minimal') {
                                                    throw new Error('Unsupported synthetic variant');
                                                }
                                                put.call(
                                                    intent,
                                                    'google.message_id',
                                                    messageId
                                                );

                                                console.log('[DEBUG] Invoking Firebase handleIntent');
                                                handler.call(
                                                    Java.cast(service, Firebase),
                                                    intent
                                                );

                                                finish(null, {
                                                    event: 'synthetic_injected',
                                                    package: pkg,
                                                    delivery_mode: 'synthetic',
                                                    planted_value: marker,
                                                    entrypoint: 'FirebaseMessagingService.handleIntent',
                                                    extras: {
                                                        sender: senderMarker,
                                                        ...(variant === 'plaintext' ? { text: marker } : {}),
                                                        'google.message_id': messageId
                                                    }
                                                });
                                            } catch (e) {
                                                console.log('[HANDLER ERROR] ' + String(e));
                                                finish(String(e), null);
                                            } finally {
                                                if (service !== null) {
                                                    service.$dispose();
                                                }
                                            }
                                        }
                                    }
                                );
                            },

                            onServiceDisconnected(name) {
                                finish('Service disconnected', null);
                            },

                            onNullBinding(name) {
                                finish('Service returned a null binding', null);
                            },

                            onBindingDied(name) {
                                finish('Service binding died', null);
                            }
                        }
                    });

                    connection = Connection.$new();

                    const bindIntent = Intent.$new(
                        'com.google.firebase.MESSAGING_EVENT'
                    );

                    bindIntent.setClassName(
                        pkg,
                        'com.sfgg.pushtest.PushService'
                    );

                    console.log('[DEBUG] Binding to PushService');
                    bound = app.bindService(
                        bindIntent,
                        connection,
                        1
                    );

                    if (!bound) {
                        finish('Service binding failed', null);
                    }

                    setTimeout(() => {
                        Java.perform(() => {
                            finish('Synthetic injection timed out', null);
                        });
                    }, 15000);

                } catch (e) {
                    console.log('[INJECTION ERROR] ' + String(e) + '\n' + (e.stack || ''));
                    reject(new Error(String(e)));
                }
            });
        });
    }
};

console.log('[SYNTHETIC] Agent loaded');
