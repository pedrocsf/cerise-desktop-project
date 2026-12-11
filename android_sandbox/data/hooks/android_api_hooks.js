'use strict';

const MAX_FIELD_LEN = 160;
const SENSITIVE_CONTENT_URIS = ['content://sms', 'content://contacts', 'content://call_log', 'content://mms'];

function clipText(val) {
  if (val === null || val === undefined) return '';
  const cleaned = String(val).replace(/[\x00-\x1f\x7f]/g, ' ').replace(/\s+/g, ' ').trim();
  return cleaned.length > MAX_FIELD_LEN ? cleaned.slice(0, MAX_FIELD_LEN) : cleaned;
}

function utcClock() {
  const d = new Date();
  const hh = String(d.getUTCHours()).padStart(2, '0');
  const mm = String(d.getUTCMinutes()).padStart(2, '0');
  const ss = String(d.getUTCSeconds()).padStart(2, '0');
  return hh + ':' + mm + ':' + ss + 'Z';
}

function emitHook(kind, flag, target, detail) {
  const payload = {
    e: 'and_hook',
    ts: utcClock(),
    prov: 'frida_hook',
    attr: 'api_hook',
    k: kind,
    f: flag,
    t: clipText(target),
    d: clipText(detail),
  };
  console.log('MALTRACE_HOOK:' + JSON.stringify(payload));
}

if (typeof Java !== 'undefined' && Java.available) {
  Java.perform(function () {
    try {
      const DexClassLoader = Java.use('dalvik.system.DexClassLoader');
      DexClassLoader.$init.implementation = function (dexPath, optDir, libPath, parent) {
        emitHook('dex_class_loader', 'DYNAMIC_DEX_API', dexPath, 'DexClassLoader');
        return this.$init(dexPath, optDir, libPath, parent);
      };
    } catch (e) {}

    try {
      const InMemDex = Java.use('dalvik.system.InMemoryDexClassLoader');
      InMemDex.$init.overloads.forEach(function (ov) {
        ov.implementation = function () {
          emitHook('in_memory_dex', 'DYNAMIC_DEX_API', 'ByteBuffer', 'InMemoryDexClassLoader');
          return ov.apply(this, arguments);
        };
      });
    } catch (e) {}

    try {
      const Runtime = Java.use('java.lang.Runtime');
      Runtime.exec.overloads.forEach(function (ov) {
        ov.implementation = function () {
          const arg0 = arguments.length > 0 ? arguments[0] : '';
          emitHook('runtime_exec', 'RUNTIME_EXEC_API', arg0, 'Runtime.exec');
          return ov.apply(this, arguments);
        };
      });
    } catch (e) {}

    try {
      const SmsManager = Java.use('android.telephony.SmsManager');
      SmsManager.sendTextMessage.overloads.forEach(function (ov) {
        ov.implementation = function () {
          const dest = arguments.length > 0 ? arguments[0] : '';
          const body = arguments.length > 2 ? arguments[2] : '';
          emitHook('sms_send', 'SMS_API_CALL', dest, 'len=' + String(body || '').length);
          return ov.apply(this, arguments);
        };
      });
    } catch (e) {}

    try {
      const ContentResolver = Java.use('android.content.ContentResolver');
      ContentResolver.query.overloads.forEach(function (ov) {
        ov.implementation = function () {
          const uri = arguments.length > 0 && arguments[0] ? String(arguments[0].toString()) : '';
          const lower = uri.toLowerCase();
          for (let i = 0; i < SENSITIVE_CONTENT_URIS.length; i++) {
            if (lower.indexOf(SENSITIVE_CONTENT_URIS[i]) === 0) {
              emitHook('content_query', 'SENSITIVE_DATA_ACCESS', uri, 'ContentResolver.query');
              break;
            }
          }
          return ov.apply(this, arguments);
        };
      });
    } catch (e) {}

    try {
      const AccService = Java.use('android.accessibilityservice.AccessibilityService');
      AccService.performGlobalAction.implementation = function (action) {
        emitHook('accessibility_action', 'ACCESSIBILITY_SCRAPE', 'action=' + action, 'performGlobalAction');
        return this.performGlobalAction(action);
      };
    } catch (e) {}

    try {
      const Cipher = Java.use('javax.crypto.Cipher');
      Cipher.getInstance.overloads.forEach(function (ov) {
        ov.implementation = function () {
          const algo = arguments.length > 0 ? arguments[0] : '';
          emitHook('crypto_cipher', 'CRYPTO_API_CALL', algo, 'Cipher.getInstance');
          return ov.apply(this, arguments);
        };
      });
    } catch (e) {}
  });
}
