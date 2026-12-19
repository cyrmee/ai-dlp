use crate::pyre::Pat;

pub const _DOMAIN_RX: Pat = Pat { pattern: "^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z]{2,63}$", flags: 32, bytes: false };
pub const MARKER_RX: Pat = Pat { pattern: "\\[REDACTED:([A-Za-z0-9_.\\-]{1,64})(?::([0-9a-f]{4}))?\\]", flags: 32, bytes: false };
pub const _MARKER_RX_B: Pat = Pat { pattern: "\\[REDACTED:([A-Za-z0-9_.\\-]{1,64})(?::([0-9a-f]{4}))?\\]", flags: 0, bytes: true };
pub const _ID_LABEL: Pat = Pat { pattern: "(?i)(uin|fin|vid|fan|individual.?id|national.?id|fayda|regid|\\brid)[^0-9\\n]{0,25}$", flags: 34, bytes: false };
pub const _NON_DIGITS: Pat = Pat { pattern: "[^0-9]", flags: 32, bytes: false };
pub const _DOMAIN_LIST_RX: Pat = Pat { pattern: "^\\s*(?:[a-z0-9.\\-]+\\s*(?:[,;]\\s*[a-z0-9.\\-]+\\s*)*)?$", flags: 32, bytes: false };
pub const _BLANK_LINE: Pat = Pat { pattern: "\\n[ \\t\\r]*\\n", flags: 32, bytes: false };
pub const _B64_RX: Pat = Pat { pattern: "[A-Za-z0-9+/]*={0,2}", flags: 32, bytes: false };
pub const _PRINTABLE_RUN: Pat = Pat { pattern: "[\\x20-\\x7e]{8,}", flags: 0, bytes: true };
pub const _B64_RUN: Pat = Pat { pattern: "(?<![A-Za-z0-9+/_\\-])([A-Za-z0-9+/_\\-]{16,}={0,2})(?![A-Za-z0-9+/=_\\-])", flags: 32, bytes: false };
pub const _B64_CRED_BEFORE: Pat = Pat { pattern: "(?i)(?:\\bbasic[ \\t]+|\\bauth[\\\"']?[ \\t]{0,3}[:=][ \\t]{0,3}[\\\"']?)$", flags: 34, bytes: false };
pub const _B64_CRED: Pat = Pat { pattern: "^([^:\\s]{1,256}):(\\S{1,256})$", flags: 32, bytes: false };
pub const _DIGITS: Pat = Pat { pattern: "[0-9][0-9 \\-]*[0-9]", flags: 32, bytes: false };
pub const _SCHEMA_KEY_BEFORE: Pat = Pat { pattern: "\"(exclusiveMaximum|exclusiveMinimum|maxContains|maxItems|maxLength|maxProperties|maximum|minContains|minItems|minLength|minProperties|minimum|multipleOf)\"\\s*:\\s*$", flags: 0, bytes: true };
pub const _STR_LITERAL: Pat = Pat { pattern: "\"[^\"\\\\]*(?:\\\\(?:.|\\Z)[^\"\\\\]*)*(?:\"|\\Z)", flags: 16, bytes: true };
pub const _U_ESCAPE: Pat = Pat { pattern: "\\\\u([0-9A-Fa-f]{4})", flags: 0, bytes: true };
pub const _FALLBACK_RULES: &[(&str, Pat, Option<i64>)] = &[("private-key", Pat { pattern: "-----BEGIN[A-Z0-9 ]{0,40}PRIVATE KEY-----[\\s\\S]{0,20000}?-----END[A-Z0-9 ]{0,40}PRIVATE KEY-----", flags: 32, bytes: false }, Some(0)), ("anthropic-api-key", Pat { pattern: "sk-ant-[A-Za-z0-9]{2,12}-[A-Za-z0-9_\\-]{30,}", flags: 32, bytes: false }, Some(0)), ("openai-api-key", Pat { pattern: "\\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_\\-]{30,}", flags: 32, bytes: false }, Some(0)), ("aws-access-token", Pat { pattern: "\\b(?:A3T[A-Z0-9]|AKIA|ASIA|ABIA|ACCA)[A-Z2-7]{16}\\b", flags: 32, bytes: false }, Some(0)), ("github-pat", Pat { pattern: "\\bgh[pousr]_[A-Za-z0-9]{36,255}\\b", flags: 32, bytes: false }, Some(0)), ("github-fine-grained-pat", Pat { pattern: "\\bgithub_pat_[A-Za-z0-9_]{50,255}\\b", flags: 32, bytes: false }, Some(0)), ("gitlab-pat", Pat { pattern: "\\bglpat-[A-Za-z0-9_\\-]{20,}\\b", flags: 32, bytes: false }, Some(0)), ("slack-token", Pat { pattern: "\\bxox[abposr]-[A-Za-z0-9\\-]{10,}", flags: 32, bytes: false }, Some(0)), ("gcp-api-key", Pat { pattern: "\\bAIza[0-9A-Za-z_\\-]{35}\\b", flags: 32, bytes: false }, Some(0)), ("stripe-access-token", Pat { pattern: "\\b(?:sk|rk)_live_[0-9A-Za-z]{20,}\\b", flags: 32, bytes: false }, Some(0)), ("jwt", Pat { pattern: "\\beyJ[A-Za-z0-9_\\-]{10,}\\.eyJ[A-Za-z0-9_\\-]{10,}\\.[A-Za-z0-9_\\-]{10,}", flags: 32, bytes: false }, Some(0)), ("url-password", Pat { pattern: "(?i)[a-z][a-z0-9+.\\-]{1,20}://[^\\s:/@\\\"'\\\\]{1,64}:([^\\s@/\\\"'\\\\<>{}]{3,128})@", flags: 34, bytes: false }, Some(1)), ("password-assignment", Pat { pattern: "(?i)(?:password|passwd|pwd|secret)[\\\"']?[ \\t]{0,3}[:=][ \\t]{0,3}(?:\\\"([^\\\"\\s]{4,200})\\\"|'([^'\\s]{4,200})'|([^\\s\\\"'`]{4,200})(?=[\\r\\n]|$))", flags: 34, bytes: false }, None), ("fayda-regid", Pat { pattern: "(?<![0-9A-Za-z_.\\-])([0-9]{29})(?![0-9A-Za-z_\\-]|\\.[0-9])", flags: 32, bytes: false }, Some(1)), ("fayda-fan-vid", Pat { pattern: "(?<![0-9A-Za-z_.\\-])([0-9]{16}|[0-9]{4}[ \\-][0-9]{4}[ \\-][0-9]{4}[ \\-][0-9]{4})(?![0-9A-Za-z_\\-]|\\.[0-9])", flags: 32, bytes: false }, Some(1)), ("fayda-fin-uin", Pat { pattern: "(?<![0-9A-Za-z_.\\-])([0-9]{12}|[0-9]{4}[ \\-][0-9]{4}[ \\-][0-9]{4})(?![0-9A-Za-z_\\-]|\\.[0-9])", flags: 32, bytes: false }, Some(1))];
pub const _FALLBACK_PLACEHOLDERS: Pat = Pat { pattern: "(?i)^(null|none|true|false|password|secret|changeme|example|x+|\\*+|<[^>]*>|\\[REDACTED:[^\\]]*\\]|9007199254740991|9007199254740992|4503599627370496)$", flags: 34, bytes: false };
pub const _FALLBACK_PW_PLACEHOLDERS: Pat = Pat { pattern: "(?i)^(null|none|nil|true|false|undefined|empty|string|required|optional|changeme|change_me|password|passwd|secret|example|placeholder|redacted|(your|my)[_-]?(password|passwd|pass|secret|token|key|api[_-]?key|value)|x+|\\*+|\\.+|<[^>]*>)$", flags: 34, bytes: false };
pub const _FALLBACK_URL_PLACEHOLDERS: Pat = Pat { pattern: "(?i)^(password|passwd|pass|pwd|secret|changeme|change_me|example|placeholder|redacted|(your|my)[_-]?(password|passwd|pass|secret|token|key|api[_-]?key|value)|x+|\\*+|\\.+)$", flags: 34, bytes: false };
pub const _FALLBACK_VARREF: Pat = Pat { pattern: "^(\\$\\{[^}]*\\}|\\$[A-Z_][A-Z0-9_]*|\\$\\([^)]*\\)|\\{\\{.*\\}\\}|%\\([^)]*\\)s)$", flags: 32, bytes: false };
pub const _FALLBACK_CODE: Pat = Pat { pattern: "(?i)[:=][ \\t]{0,3}([a-z_][a-z_.]*(\\([^()\"']*\\)[);,]*|[);,]+)|\\$[0-9]+)[\\r\\n]?$", flags: 34, bytes: false };
pub const _FALLBACK_URLVAR: Pat = Pat { pattern: "^\\$[A-Z_][A-Z0-9_]*$", flags: 32, bytes: false };
pub const _FALLBACK_PWD: Pat = Pat { pattern: "^PWD=(?:~|/)[A-Za-z0-9_.\\-/~]*$", flags: 32, bytes: false };
pub const _PWD_LINE_START: Pat = Pat { pattern: "(?:^|\\n)(?:export[ \\t]+|declare -x[ \\t]+)?(?:OLD)?$", flags: 32, bytes: false };
pub const _PII_RX: &[(&str, Pat)] = &[("et-phone", Pat { pattern: "(?<![0-9A-Za-z_.+\\-])((?:(?:\\+|00)251|\\(\\+?251\\)|251)[ \\-]?[79](?:[ \\-]?[0-9]){8}|0[79](?:[ \\-]?[0-9]){8})(?![0-9A-Za-z_\\-]|\\.[0-9])", flags: 32, bytes: false }), ("et-tin", Pat { pattern: "(?i:\\b(?:tin(?:[ _\\-]?(?:no|num|number))?|tax[ _\\-]?(?:payer[ _\\-]?)?(?:id|number|no|identification(?:[ _\\-]?(?:no|number))?|registration(?:[ _\\-]?(?:no|number))?))\\b)[\\\"']?[^0-9A-Za-z\\n]{0,15}(?:(?:is|was|number|no|num|nr)[^0-9A-Za-z\\n]{1,5})?((?:[0-9][ \\-]?){9}[0-9])(?![0-9A-Za-z_\\-]|\\.[0-9])", flags: 32, bytes: false }), ("bank-account", Pat { pattern: "(?i:\\b(?:bank[ _\\-]?(?:account|acct|acc)(?:[ _\\-]?(?:no|num|number))?|(?:account|acct|acc|a/c)[ _\\-]?(?:no|num|number)|(?:account|acct|a/c)[ _]?#))\\.?[\\\"']?[^0-9A-Za-z\\n]{0,15}(?:(?:is|was|number|no|num|nr)[^0-9A-Za-z\\n]{1,5})?([0-9](?:[ \\-]?[0-9]){7,17})(?![0-9A-Za-z_\\-]|\\.[0-9])", flags: 32, bytes: false }), ("passport-number", Pat { pattern: "(?i:\\bpassport(?:[ _\\-]?(?:no|num|number|id|#))?)\\.?[\\\"']?[^0-9A-Za-z\\n]{0,15}(?:(?:is|was|number|no|num|nr)[^0-9A-Za-z\\n]{1,5})?([A-Za-z]{1,2}[0-9]{6,9})(?![0-9A-Za-z_\\-])", flags: 32, bytes: false }), ("email-address", Pat { pattern: "(?<![A-Za-z0-9._%+\\-])([A-Za-z0-9](?:[A-Za-z0-9._%+\\-]{0,62}[A-Za-z0-9_%+\\-])?@(?:[A-Za-z0-9](?:[A-Za-z0-9\\-]{0,61}[A-Za-z0-9])?\\.)+[A-Za-z]{2,24})(?![A-Za-z0-9\\-]|\\.[A-Za-z0-9])", flags: 32, bytes: false }), ("credit-card", Pat { pattern: "(?<![0-9A-Za-z_.+\\-])([0-9]{13,19}|[0-9]{4}(?:[ \\-][0-9]{4}){2,3}(?:[ \\-][0-9]{1,3})?|[0-9]{4}[ \\-][0-9]{6}[ \\-][0-9]{4,5})(?![0-9A-Za-z_\\-]|\\.[0-9])", flags: 32, bytes: false }), ("iban", Pat { pattern: "(?<![0-9A-Za-z_])([A-Z]{2}[0-9]{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?)(?![0-9A-Za-z_])", flags: 32, bytes: false }), ("person-name", Pat { pattern: "(?i:\\b(?:full|first|last|middle|given|family|sur|maiden|father'?s?|grand[ _\\-]?father'?s?|mother'?s?|person|customer|applicant|citizen|holder|account[ _\\-]?holder|resident|beneficiary|patient|employee|student)[ _\\-]?name)[\\\"']?[ \\t]{0,3}[:=][ \\t]{0,3}[\\\"']?((?:[A-Z][a-z'\\-]{1,30}|[\\u1200-\\u137F]{2,30})(?: (?:[A-Z][a-z'\\-]{1,30}|[\\u1200-\\u137F]{2,30})){0,4})(?![A-Za-z\\u1200-\\u137F])", flags: 32, bytes: false })];
pub const _EMAIL_NOREPLY: Pat = Pat { pattern: "(?i)^(?:no-?reply|do-?not-?reply|bounces?)(?:[+._\\-].*)?$", flags: 34, bytes: false };
pub const _URL_USER_BEFORE: Pat = Pat { pattern: "(?i)(?<![A-Za-z0-9+.\\-])(?:ssh|sftp|scp|git|git\\+ssh|rsync|rediss?|amqps?|mongodb(?:\\+srv)?|postgres(?:ql)?|mysql|mariadb|ftps?|smb|ldaps?|smtps?|imaps?|nats|mqtts?|kafka)://$", flags: 34, bytes: false };
pub const _SSH_BEFORE: Pat = Pat { pattern: "(?:^|[\\s;&|(`$])(?:ssh|sftp|mosh|ssh-copy-id)[ \\t]+(?:-[A-Za-z0-9]+(?:[ \\t]+[^\\s\\-]\\S*)?[ \\t]+)*$", flags: 32, bytes: false };
pub const _REMOTE_PATH_AFTER: Pat = Pat { pattern: ":(?:~|/|\\./|[A-Za-z0-9._\\-]+/)", flags: 32, bytes: false };
pub const _COPY_COMMAND: Pat = Pat { pattern: "(?:^|[\\s;&|(`$])(?:scp|rsync|sftp|git|rclone|borg|restic)(?=\\s)", flags: 32, bytes: false };
pub const _TIME_AFTER: Pat = Pat { pattern: ":[0-5][0-9]", flags: 32, bytes: false };
pub const _DATE_AND_HOUR: Pat = Pat { pattern: "^[0-3][0-9][ \\-][0-3][0-9][ \\-](?:19|20)[0-9]{2}[ \\-][0-2][0-9]$", flags: 32, bytes: false };
pub const _AUDIT_ASSIGN: Pat = Pat { pattern: "(?i)(?<![A-Za-z0-9])([A-Za-z0-9_.\\-]*(?:pass(?:word|wd|phrase)?|pwd|secret|token|api[_.\\-]?key|access[_.\\-]?key|private[_.\\-]?key|credentials?|auth[_.\\-]?key|client[_.\\-]?secret|signing[_.\\-]?key|encryption[_.\\-]?key|master[_.\\-]?key)[A-Za-z0-9_.\\-]*)[\\\"']?[ \\t]{0,3}[:=][ \\t]{0,3}[\\\"']?((?:(?!(?:\\\\[nrt])+(?:[A-Za-z_][\\w.\\-]*[ \\t]{0,3}[:=]|[\\s\\\"'`]|$))[^\\s\\\"'`]){6,200})", flags: 34, bytes: false };
pub const _AUDIT_KEY_SKIP: Pat = Pat { pattern: "(?i)(tokens|count|max|min|limit|budget|usage|type|method|policy|length|url|uri|endpoint|file|path|dir|name|header|expir|ttl|timeout|enabled|required|field|label|hint|reset|rule|strength|regex|pattern|mode|kind|format)", flags: 34, bytes: false };
pub const _AUDIT_CLI: Pat = Pat { pattern: "(?:(?<=\\s)-p|--password[= ]|\\b(?:PGPASSWORD|MYSQL_PWD|REDISCLI_AUTH)=|\\bsshpass\\s+-p\\s*)['\\\"]?([^\\s'\\\"]{4,200})", flags: 32, bytes: false };
pub const _AUDIT_BASIC: Pat = Pat { pattern: "(?<=\\s)(?:-u|--user)\\s+['\\\"]?(?!\\+)[^\\s:'\\\"@]{1,64}:([^\\s'\\\"@]{4,200})", flags: 32, bytes: false };
pub const _AUDIT_TOKEN: Pat = Pat { pattern: "(?<![A-Za-z0-9+/_\\-.~])([A-Za-z0-9+_\\-~]{24,100}={0,2})(?![A-Za-z0-9+/=_\\-.~])", flags: 32, bytes: false };
pub const _WORDISH: Pat = Pat { pattern: "[a-z]{4,}|[A-Z][a-z]{3,}", flags: 32, bytes: false };
pub const _AUDIT_NAME_PREFIX: Pat = Pat { pattern: "^[A-Za-z_][A-Za-z0-9_.\\-]{0,63}[=:]", flags: 32, bytes: false };
pub const _AUDIT_TOKEN_SKIP: Pat = Pat { pattern: "(?i)^(toolu_|srvtoolu_|msg_|req_|call_|chatcmpl-|file_|sha\\d+-|run_|resp_|thread_|asst_|org-|user_|sess_|evt_|[0-9a-f-]+$)", flags: 34, bytes: false };
pub const _AUDIT_UUIDISH: Pat = Pat { pattern: "[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-", flags: 32, bytes: false };
pub const _AUDIT_CODEISH: Pat = Pat { pattern: "^(?:[A-Za-z_][A-Za-z0-9_]*\\.)+[A-Za-z_][A-Za-z0-9_]*[();,]*$|.*\\(|^[A-Za-z_]+[;,]$|^[A-Za-z_][A-Za-z0-9_.]*\\[", flags: 32, bytes: false };
pub const _AUDIT_WORDS: Pat = Pat { pattern: "^[A-Za-z]+(?:[_.\\-][A-Za-z]+)*$", flags: 32, bytes: false };
pub const _AUDIT_TEMPLATE: Pat = Pat { pattern: "^\\{[^{}\\s]*\\}$", flags: 32, bytes: false };
pub const _AUDIT_PATH: Pat = Pat { pattern: "^(?:~|\\.{1,2})?(?:/[A-Za-z0-9_.\\-]+)+/?$", flags: 32, bytes: false };
pub const _AUDIT_NOT_SECRET: Pat = Pat { pattern: "(?i)^(?:sha-?(?:1|224|256|384|512)|sha3-(?:224|256|384|512)|md5|argon2(?:id|i|d)?|pbkdf2(?:[-_]?(?:hmac[-_]?)?sha\\d+)?|hmac[-_]?sha\\d+|[hrep]s(?:256|384|512)|aes[-_]?(?:128|192|256)(?:[-_](?:gcm|cbc|ctr|ecb))?|rsa[-_]?(?:1024|2048|3072|4096)|ed25519|x25519|secp256[kr]1|base(?:64(?:url)?|32|58)|utf-?(?:8|16)|latin-?1|oauth2|(?:[\\^~]|[<>]=?)?v?\\d+(?:\\.\\d+){1,3}(?:[-+](?:rc|alpha|beta|dev|pre|post|build|snapshot)?\\.?\\d{0,4})?|\\d{4}-\\d{2}-\\d{2}(?:[t_]\\d{2}:\\d{2}(?::\\d{2})?(?:\\.\\d+)?(?:z|[+-]\\d{2}:?\\d{2})?)?|lambda:?|[:@][a-z]+(?:_[a-z]+)*|#\\{[a-z_]+(?:\\.[a-z_]+)*\\}?|[a-z_][a-z0-9_.]*\\()$", flags: 34, bytes: false };
pub const _FALLBACK_NOT_SECRET: Pat = Pat { pattern: "(?i)^[^:=]*[:=][ \\t]{0,3}(?:sha-?(?:1|224|256|384|512)|sha3-(?:224|256|384|512)|md5|argon2(?:id|i|d)?|pbkdf2(?:[-_]?(?:hmac[-_]?)?sha\\d+)?|hmac[-_]?sha\\d+|[hrep]s(?:256|384|512)|aes[-_]?(?:128|192|256)(?:[-_](?:gcm|cbc|ctr|ecb))?|rsa[-_]?(?:1024|2048|3072|4096)|ed25519|x25519|secp256[kr]1|base(?:64(?:url)?|32|58)|utf-?(?:8|16)|latin-?1|oauth2|(?:[\\^~]|[<>]=?)?v?\\d+(?:\\.\\d+){1,3}(?:[-+](?:rc|alpha|beta|dev|pre|post|build|snapshot)?\\.?\\d{0,4})?|\\d{4}-\\d{2}-\\d{2}(?:[t_]\\d{2}:\\d{2}(?::\\d{2})?(?:\\.\\d+)?(?:z|[+-]\\d{2}:?\\d{2})?)?|lambda:?|[:@][a-z]+(?:_[a-z]+)*|#\\{[a-z_]+(?:\\.[a-z_]+)*\\}?|[a-z_][a-z0-9_.]*\\()[\\r\\n]?$", flags: 34, bytes: false };
pub const _AUDIT_PHRASE: Pat = Pat { pattern: "(?i)(?<![A-Za-z0-9])([A-Za-z0-9_.\\-]*(?:pass(?:word|wd|phrase)|pwd|secret|mnemonic|(?:seed|recovery)[_-]?phrase)[A-Za-z0-9_.\\-]*)[\\\"']?[ \\t]{0,3}[:=][ \\t]{0,3}([\\\"'])((?-i:[a-z]+(?: [a-z]+){2,23}))\\2", flags: 34, bytes: false };
pub const _AUDIT_YAML_BLOCK: Pat = Pat { pattern: "(?im)^([ \\t]*)(?:- )?[\\\"']?([A-Za-z0-9_.\\-]*(?:pass(?:word|wd|phrase)?|pwd|secret|token|api[_.\\-]?key|access[_.\\-]?key|private[_.\\-]?key|credentials?|auth[_.\\-]?key|client[_.\\-]?secret|signing[_.\\-]?key|encryption[_.\\-]?key|master[_.\\-]?key)[A-Za-z0-9_.\\-]*)[\\\"']?:[ \\t]*[>|][+\\-]?[0-9]?[ \\t]*\\r?\\n\\1[ \\t]+(\\S{6,200})[ \\t]*\\r?$", flags: 42, bytes: false };
pub const _AUDIT_NEXT_LINE: Pat = Pat { pattern: "(?im)^[ \\t>*\\-#]*(?:pass(?:word|phrase)|passwd)[ \\t]*:[ \\t]*\\r?\\n[ \\t]*(\\S{6,200})[ \\t]*\\r?$", flags: 42, bytes: false };
pub const _AUDIT_COOKIE: Pat = Pat { pattern: "(?i)(?:\\b(?:set-cookie|cookie)[\\\"']?[ \\t]*:|(?<=\\s)(?:-b|--cookie)[ \\t])[ \\t]*[\\\"']?([^\\r\\n\\\"']{8,4000})", flags: 34, bytes: false };
pub const _COOKIE_PAIR: Pat = Pat { pattern: "(?:^|;)[ \\t]*([A-Za-z0-9_.\\-]{1,64})=([^;\\s\\\"']{16,2000})", flags: 32, bytes: false };
pub const _COOKIE_NAME: Pat = Pat { pattern: "(?i)sess|sid$|auth|token|jwt|csrf|xsrf|login|remember|secret", flags: 34, bytes: false };
pub const _AUDIT_BEARER: Pat = Pat { pattern: "(?i)\\bauthorization[\\\"']?[ \\t]*[:=][ \\t]*[\\\"']?(?:bearer|token|apikey|api-key)[ \\t]+([^\\s\\\"'`,;]{8,400})", flags: 34, bytes: false };
pub const _AUDIT_FLAG: Pat = Pat { pattern: "(?<=\\s)--(?:token|api-?key|api-token|access-token|auth-token|client-secret|secret-key)(?:=|[ \\t]+)['\\\"]?([^\\s'\\\"]{6,200})", flags: 32, bytes: false };
pub const _AUDIT_XML: Pat = Pat { pattern: "(?i)<([A-Za-z0-9_.\\-:]{0,60}(?:pass(?:word|wd|phrase)?|pwd|secret|token|api[_.\\-]?key|access[_.\\-]?key|private[_.\\-]?key|credentials?|auth[_.\\-]?key|client[_.\\-]?secret|signing[_.\\-]?key|encryption[_.\\-]?key|master[_.\\-]?key)[A-Za-z0-9_.\\-]{0,60})>([^<>\\s]{6,200})</", flags: 34, bytes: false };
pub const _AUDIT_XML_ATTR: Pat = Pat { pattern: "(?i)\\b(?:key|name)=[\\\"']([^\\\"'<>]{0,60}(?:pass(?:word|wd|phrase)?|pwd|secret|token|api[_.\\-]?key|access[_.\\-]?key|private[_.\\-]?key|credentials?|auth[_.\\-]?key|client[_.\\-]?secret|signing[_.\\-]?key|encryption[_.\\-]?key|master[_.\\-]?key)[^\\\"'<>]{0,60})[\\\"'][ \\t]+value=[\\\"']([^\\\"'<>]{6,200})[\\\"']", flags: 34, bytes: false };
pub const _AUDIT_PROSE: Pat = Pat { pattern: "(?i)\\b(pass(?:word|phrase|code)|pwd|secret|token|api[ _\\-]?key)[ \\t]+(?:is|was)[ \\t]+[\\\"'`]?([^\\s\\\"'`]{6,200})", flags: 34, bytes: false };
pub const _PROSE_UNIT_AFTER: Pat = Pat { pattern: "[ \\t]+(?:characters?|chars|bytes?|bits?|digits?|seconds?|minutes?|hours?|days?|tokens|long)\\b", flags: 32, bytes: false };
pub const _PROSE_PART: Pat = Pat { pattern: "[-_/.]", flags: 32, bytes: false };
pub const _BOUNDARY: Pat = Pat { pattern: "boundary=\"?([^\";]+)\"?", flags: 34, bytes: false };
pub const _BASE64_TRANSFER: Pat = Pat { pattern: "(?im)^content-transfer-encoding:\\s*base64", flags: 10, bytes: true };
pub const _MULTIPART_PART: Pat = Pat { pattern: "Content-Disposition:([^\\r\\n]*)\\r?\\n(?:[^\\r\\n]+\\r?\\n)*?Content-Type:\\s*([\\w.+\\-]+/[\\w.+\\-]+)", flags: 2, bytes: true };
pub const _FILENAME: Pat = Pat { pattern: "filename=\"([^\"\\r\\n]{0,200})\"", flags: 2, bytes: true };
pub const _REQUEST_ID: Pat = Pat { pattern: "^\\d{13}-[0-9a-f]{8}$", flags: 32, bytes: false };
pub const _AFFINITY_KEY: Pat = Pat { pattern: "\"messages\"\\s*:\\s*\\[", flags: 0, bytes: true };
pub const _JSON_TOKEN: Pat = Pat { pattern: "\"[^\"\\\\]*(?:\\\\(?:.|\\Z)[^\"\\\\]*)*(?:\"|\\Z)|[{}\\[\\]]", flags: 16, bytes: true };
pub const GITLEAKS_TIMEOUT: i64 = 120;
pub const GITLEAKS_CHUNK: i64 = 400000;
pub const GITLEAKS_PARALLEL: i64 = 4;
pub const MIN_LEN: i64 = 4;
pub const SHORT_LEN: i64 = 8;
pub const CACHE_SIZE: i64 = 50000;
pub const DEFAULT_DOMAINS: &[&str] = &["anthropic.com", "claude.ai", "claude.com"];
pub const ECHO_HEADER: &str = "x-ai-dlp-echo";
pub const EVENTS_MAX_BYTES: i64 = 20000000;
pub const MARKER_ID_LEN: i64 = 4;
pub const _VERHOEFF_D: &[&[i64]] = &[&[0, 1, 2, 3, 4, 5, 6, 7, 8, 9], &[1, 2, 3, 4, 0, 6, 7, 8, 9, 5], &[2, 3, 4, 0, 1, 7, 8, 9, 5, 6], &[3, 4, 0, 1, 2, 8, 9, 5, 6, 7], &[4, 0, 1, 2, 3, 9, 5, 6, 7, 8], &[5, 9, 8, 7, 6, 0, 4, 3, 2, 1], &[6, 5, 9, 8, 7, 1, 0, 4, 3, 2], &[7, 6, 5, 9, 8, 2, 1, 0, 4, 3], &[8, 7, 6, 5, 9, 3, 2, 1, 0, 4], &[9, 8, 7, 6, 5, 4, 3, 2, 1, 0]];
pub const _VERHOEFF_P: &[&[i64]] = &[&[0, 1, 2, 3, 4, 5, 6, 7, 8, 9], &[1, 5, 7, 6, 2, 8, 3, 0, 9, 4], &[5, 8, 0, 3, 7, 9, 6, 1, 4, 2], &[8, 9, 1, 6, 0, 4, 3, 5, 2, 7], &[9, 4, 5, 3, 1, 2, 6, 8, 7, 0], &[4, 2, 8, 6, 5, 7, 3, 9, 0, 1], &[2, 7, 9, 3, 8, 0, 6, 4, 1, 5], &[7, 0, 4, 6, 9, 1, 3, 2, 5, 8]];
pub const CHECKSUM_RULES: &[&str] = &["fayda-fin-uin", "fayda-fan-vid"];
pub const _ON_OFF: &[&str] = &["on", "off", "true", "false", "yes", "no", "1", "0"];
pub const SCAN_MEMORY_MIN: i64 = 67108864;
pub const SCAN_MEMORY_MAX: i64 = 17179869184;
pub const LEARN_TTL: i64 = 604800;
pub const LEARN_MAX: i64 = 5000;
pub const LEARN_SAVE_EVERY: i64 = 30;
pub const GITLEAKS_STRETCH: i64 = 20000;
pub const GITLEAKS_WINDOW: i64 = 16000;
pub const GITLEAKS_OVERLAP: i64 = 4096;
pub const _GITLEAKS_SLACK: i64 = 2000;
pub const _SCHEMA_NUMBER_KEYS: &[&str] = &["exclusiveMaximum", "exclusiveMinimum", "maxContains", "maxItems", "maxLength", "maxProperties", "maximum", "minContains", "minItems", "minLength", "minProperties", "minimum", "multipleOf"];
pub const _MAGIC: &[&[u8]] = &[b"\x89PNG\x0d\x0a\x1a\x0a", b"\xff\xd8\xff", b"GIF87a", b"GIF89a", b"%PDF-"];
pub const OCR_MAX_BYTES: i64 = 25000000;
pub const OCR_MAX_PAGES: i64 = 20;
pub const OCR_MAX_PIXELS: i64 = 40000000;
pub const OCR_DPI: i64 = 200;
pub const OCR_MAX_PDF_IMAGES: i64 = 50;
pub const OCR_TIMEOUT: i64 = 60;
pub const OCR_REQUEST_DEADLINE: i64 = 180;
pub const OCR_MAX_ITEMS: i64 = 20;
pub const OCR_MEMORY: i64 = 2147483648;
pub const OCR_FILE_SIZE: i64 = 536870912;
pub const OCR_CACHE: i64 = 2000;
pub const B64_RUN_MAX: i64 = 100000;
pub const B64_RUNS_PER_TEXT: i64 = 200;
pub const _ESCAPE_BEFORE: &[u8] = b"(?<=\\\\[ntrbf/\"\\\\])|(?<=\\\\u[0-9A-Fa-f]{4})";
pub const MARKER_LABELS: &[&str] = &["bank-account", "basic-auth", "credit-card", "email-address", "et-phone", "et-tin", "iban", "known-secret", "passport-number", "password-assignment", "password-like", "person-name", "possible-password", "possible-token", "token-like", "url-password"];
pub const MATCHER_CACHE_SIZE: i64 = 64;
pub const _NUM_BEFORE: &str = "(?<![0-9A-Za-z_.\\-])";
pub const _NUM_AFTER: &str = "(?![0-9A-Za-z_\\-]|\\.[0-9])";
pub const _WORD_BEFORE_U: &str = "(?<![^\\W_])";
pub const _WORD_AFTER_U: &str = "(?![^\\W_])";
pub const _WORD_BEFORE: &str = "(?<![A-Za-z0-9])";
pub const _WORD_AFTER: &str = "(?![A-Za-z0-9])";
pub const _ESC_BEFORE: &str = "(?<=\\\\[ntrbf/\"\\\\])|(?<=\\\\u[0-9A-Fa-f]{4})";
pub const PRESENCE_CACHE_SIZE: i64 = 60000;
pub const SEG_CACHE_SIZE: i64 = 50000;
pub const SEG_CACHE_BYTES: i64 = 32000000;
pub const MAX_REPLACE_PASSES: i64 = 4;
pub const PASSWORD_RULES: &[&str] = &["password-assignment", "url-password"];
pub const API_WORDS: &[&str] = &["any", "application/pdf", "assistant", "auto", "base64", "developer", "document", "ephemeral", "file", "function", "function_call", "function_call_output", "image", "image/gif", "image/jpeg", "image/png", "image/webp", "image_url", "input_file", "input_image", "input_text", "json_object", "json_schema", "message", "none", "output_text", "redacted_thinking", "server_tool_use", "system", "text", "text/plain", "thinking", "tool", "tool_result", "tool_use", "url", "user", "web_search_tool_result"];
pub const PII_CATEGORIES: &[(&str, (&str, bool))] = &[("phone", ("et-phone", true)), ("email", ("email-address", true)), ("card", ("credit-card", true)), ("iban", ("iban", true)), ("tin", ("et-tin", true)), ("bank-account", ("bank-account", true)), ("passport", ("passport-number", true)), ("names", ("person-name", false))];
pub const PII_RULES: &[&str] = &["bank-account", "credit-card", "email-address", "et-phone", "et-tin", "iban", "passport-number", "person-name"];
pub const PII_DEFAULT: &[&str] = &["bank-account", "credit-card", "email-address", "et-phone", "et-tin", "iban", "passport-number"];
pub const _PII_BEFORE: &str = "(?<![0-9A-Za-z_.+\\-])";
pub const _PII_AFTER: &str = "(?![0-9A-Za-z_\\-]|\\.[0-9])";
pub const _PII_GAP: &str = "[\\\"']?[^0-9A-Za-z\\n]{0,15}(?:(?:is|was|number|no|num|nr)[^0-9A-Za-z\\n]{1,5})?";
pub const _NAME_NOT: &[&str] = &["Any", "Char", "Column", "Example", "False", "Field", "Integer", "Jane Doe", "John Doe", "Mapped", "Name", "None", "Null", "Nullable", "Number", "Object", "Optional", "Required", "Str", "String", "Text", "True", "Type", "Undefined", "Unknown", "Value", "Varchar"];
pub const _EMAIL_SYSTEM_USERS: &[&str] = &["centos", "debian", "ec2-user", "fedora", "git", "mailer-daemon", "nobody", "postgres", "postmaster", "root", "ubuntu", "www-data"];
pub const _EMAIL_DOMAINS_EXEMPT: &[&str] = &["example.com", "example.org", "example.net", "example", "test", "invalid", "localhost", "local", "users.noreply.github.com", "gserviceaccount.com", "yourdomain.com", "yourcompany.com", "domain.com"];
pub const _PII_PRIORITY: &[&str] = &["person-name", "passport-number", "et-tin", "bank-account", "iban", "credit-card", "email-address", "et-phone"];
pub const _AUDIT_KEY_WORDS: &str = "pass(?:word|wd|phrase)?|pwd|secret|token|api[_.\\-]?key|access[_.\\-]?key|private[_.\\-]?key|credentials?|auth[_.\\-]?key|client[_.\\-]?secret|signing[_.\\-]?key|encryption[_.\\-]?key|master[_.\\-]?key";
pub const _AUDIT_RUN_END: &str = " \u{9}\u{d}\u{a}\"'`<>()[]{},;|";
pub const AUDIT_SKIP_KEYS: &[&str] = &["additional_metadata", "anonymous_id", "cache_control", "citations", "conversation_id", "data", "device_id", "encrypted_content", "event_id", "file_id", "id", "media_type", "message_id", "metadata", "model", "name", "organization_uuid", "parent_id", "request_id", "role", "session_id", "signature", "source", "span_id", "stop_reason", "tool_use_id", "trace_id", "type", "url", "user_id", "uuid"];
pub const AUDIT_CACHE_MAX: i64 = 50000;
pub const _NOT_SECRET_ALTS: &str = "sha-?(?:1|224|256|384|512)|sha3-(?:224|256|384|512)|md5|argon2(?:id|i|d)?|pbkdf2(?:[-_]?(?:hmac[-_]?)?sha\\d+)?|hmac[-_]?sha\\d+|[hrep]s(?:256|384|512)|aes[-_]?(?:128|192|256)(?:[-_](?:gcm|cbc|ctr|ecb))?|rsa[-_]?(?:1024|2048|3072|4096)|ed25519|x25519|secp256[kr]1|base(?:64(?:url)?|32|58)|utf-?(?:8|16)|latin-?1|oauth2|(?:[\\^~]|[<>]=?)?v?\\d+(?:\\.\\d+){1,3}(?:[-+](?:rc|alpha|beta|dev|pre|post|build|snapshot)?\\.?\\d{0,4})?|\\d{4}-\\d{2}-\\d{2}(?:[t_]\\d{2}:\\d{2}(?::\\d{2})?(?:\\.\\d+)?(?:z|[+-]\\d{2}:?\\d{2})?)?|lambda:?|[:@][a-z]+(?:_[a-z]+)*|#\\{[a-z_]+(?:\\.[a-z_]+)*\\}?|[a-z_][a-z0-9_.]*\\(";
pub const _SSH_PUBLIC_BLOB: &[&str] = &["AAAAB3NzaC1", "AAAAC3NzaC1", "AAAAE2VjZHNh", "AAAAGnNrLXNz", "AAAAInNrLWVj"];
pub const _FINGERPRINT_BEFORE: &str = "SHA256:";
pub const _PHRASE_EVERYDAY: &[&str] = &["a", "an", "and", "are", "at", "be", "been", "by", "can", "changeme", "choose", "confirm", "current", "enter", "example", "for", "from", "here", "in", "incorrect", "invalid", "is", "it", "its", "key", "must", "my", "new", "no", "none", "not", "null", "of", "old", "on", "or", "our", "passphrase", "password", "please", "repeat", "required", "sample", "secret", "set", "should", "string", "test", "text", "that", "the", "their", "there", "these", "this", "those", "to", "token", "type", "value", "was", "will", "with", "wrong", "you", "your"];
pub const _PROSE_DESCRIBES: &[&str] = &["backed", "based", "bit", "bits", "bound", "byte", "bytes", "character", "characters", "chars", "compatible", "compliant", "dated", "defined", "derived", "digit", "digits", "encoded", "encrypted", "formatted", "generated", "hashed", "issued", "lived", "maximum", "minimum", "prefixed", "safe", "salted", "scoped", "sensitive", "signed", "suffixed", "tested"];
pub const REVEAL_HOLD: i64 = 96;
pub const ATTACHMENTS_SEEN_MAX: i64 = 20000;
pub const ECH_EXTENSION: i64 = 65037;
pub const AI_ADDRESSES_MAX: i64 = 20000;
pub const RESOLVE_EVERY: i64 = 600;
pub const REQUEST_MAX_BYTES: i64 = 1000000;
pub const _SAFE_HEADERS: &[&str] = &["accept", "accept-encoding", "accept-language", "anthropic-beta", "anthropic-version", "cache-control", "connection", "content-encoding", "content-length", "content-type", "dnt", "host", "openai-beta", "origin", "pragma", "priority", "sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform", "sec-fetch-dest", "sec-fetch-mode", "sec-fetch-site", "te", "user-agent", "x-app"];
pub const LOOSE_LOG_MAX_BYTES: i64 = 5000000;
pub const LOOSE_CONTEXT: i64 = 80;
pub const UNDECODABLE_NOTE: &str = "undecodable content-encoding: ";
pub const SWITCH_INTERVAL: f64 = 0.001;
pub const WORKER_TIMEOUT: i64 = 360;
pub const WORKER_MAX_AUTO: i64 = 6;
pub const PLACED_MAX: i64 = 10000;
pub const SMALL_BODY: i64 = 16384;
pub const LOAD_HALF_LIFE: i64 = 600;
pub const AFFINITY_SCAN_MAX: i64 = 1000000;
pub const MAX_THREADS_CAP: i64 = 16;
pub const SCAN_MEMORY_AUTO_MIN: i64 = 268435456;
pub const SCAN_MEMORY_AUTO_MAX: i64 = 1073741824;
pub const RUST_WAITERS: i64 = 64;
pub const RUST_RETRY: i64 = 60;
pub const RUST_HUNG_NOTE: &str = "Rust scan engine failed (TimeoutError); scanned by the Python engine";
pub const RUST_BUSY_NOTE: &str = "Rust scan engine too busy (TimeoutError); scanned by the Python engine";
pub const FALLBACK_WORKER_IDLE: i64 = 300;
pub const MMAP_THRESHOLD: i64 = 1048576;
pub const VAULT_MAX: i64 = 2000;
pub const REJECTED_EVERY: i64 = 600;
pub const HANGUPS_TO_REPORT: i64 = 3;
pub const HANGUP_WINDOW: i64 = 120;
pub const VERSION: &str = "0.6.0";


pub const ALL_PATTERNS: &[(&str, Pat)] = &[
    ("_DOMAIN_RX", Pat { pattern: "^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z]{2,63}$", flags: 32, bytes: false }),
    ("MARKER_RX", Pat { pattern: "\\[REDACTED:([A-Za-z0-9_.\\-]{1,64})(?::([0-9a-f]{4}))?\\]", flags: 32, bytes: false }),
    ("_MARKER_RX_B", Pat { pattern: "\\[REDACTED:([A-Za-z0-9_.\\-]{1,64})(?::([0-9a-f]{4}))?\\]", flags: 0, bytes: true }),
    ("_ID_LABEL", Pat { pattern: "(?i)(uin|fin|vid|fan|individual.?id|national.?id|fayda|regid|\\brid)[^0-9\\n]{0,25}$", flags: 34, bytes: false }),
    ("_NON_DIGITS", Pat { pattern: "[^0-9]", flags: 32, bytes: false }),
    ("_DOMAIN_LIST_RX", Pat { pattern: "^\\s*(?:[a-z0-9.\\-]+\\s*(?:[,;]\\s*[a-z0-9.\\-]+\\s*)*)?$", flags: 32, bytes: false }),
    ("_BLANK_LINE", Pat { pattern: "\\n[ \\t\\r]*\\n", flags: 32, bytes: false }),
    ("_B64_RX", Pat { pattern: "[A-Za-z0-9+/]*={0,2}", flags: 32, bytes: false }),
    ("_PRINTABLE_RUN", Pat { pattern: "[\\x20-\\x7e]{8,}", flags: 0, bytes: true }),
    ("_B64_RUN", Pat { pattern: "(?<![A-Za-z0-9+/_\\-])([A-Za-z0-9+/_\\-]{16,}={0,2})(?![A-Za-z0-9+/=_\\-])", flags: 32, bytes: false }),
    ("_B64_CRED_BEFORE", Pat { pattern: "(?i)(?:\\bbasic[ \\t]+|\\bauth[\\\"']?[ \\t]{0,3}[:=][ \\t]{0,3}[\\\"']?)$", flags: 34, bytes: false }),
    ("_B64_CRED", Pat { pattern: "^([^:\\s]{1,256}):(\\S{1,256})$", flags: 32, bytes: false }),
    ("_DIGITS", Pat { pattern: "[0-9][0-9 \\-]*[0-9]", flags: 32, bytes: false }),
    ("_SCHEMA_KEY_BEFORE", Pat { pattern: "\"(exclusiveMaximum|exclusiveMinimum|maxContains|maxItems|maxLength|maxProperties|maximum|minContains|minItems|minLength|minProperties|minimum|multipleOf)\"\\s*:\\s*$", flags: 0, bytes: true }),
    ("_STR_LITERAL", Pat { pattern: "\"[^\"\\\\]*(?:\\\\(?:.|\\Z)[^\"\\\\]*)*(?:\"|\\Z)", flags: 16, bytes: true }),
    ("_U_ESCAPE", Pat { pattern: "\\\\u([0-9A-Fa-f]{4})", flags: 0, bytes: true }),
    ("_FALLBACK_RULES[0][1]", Pat { pattern: "-----BEGIN[A-Z0-9 ]{0,40}PRIVATE KEY-----[\\s\\S]{0,20000}?-----END[A-Z0-9 ]{0,40}PRIVATE KEY-----", flags: 32, bytes: false }),
    ("_FALLBACK_RULES[1][1]", Pat { pattern: "sk-ant-[A-Za-z0-9]{2,12}-[A-Za-z0-9_\\-]{30,}", flags: 32, bytes: false }),
    ("_FALLBACK_RULES[2][1]", Pat { pattern: "\\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_\\-]{30,}", flags: 32, bytes: false }),
    ("_FALLBACK_RULES[3][1]", Pat { pattern: "\\b(?:A3T[A-Z0-9]|AKIA|ASIA|ABIA|ACCA)[A-Z2-7]{16}\\b", flags: 32, bytes: false }),
    ("_FALLBACK_RULES[4][1]", Pat { pattern: "\\bgh[pousr]_[A-Za-z0-9]{36,255}\\b", flags: 32, bytes: false }),
    ("_FALLBACK_RULES[5][1]", Pat { pattern: "\\bgithub_pat_[A-Za-z0-9_]{50,255}\\b", flags: 32, bytes: false }),
    ("_FALLBACK_RULES[6][1]", Pat { pattern: "\\bglpat-[A-Za-z0-9_\\-]{20,}\\b", flags: 32, bytes: false }),
    ("_FALLBACK_RULES[7][1]", Pat { pattern: "\\bxox[abposr]-[A-Za-z0-9\\-]{10,}", flags: 32, bytes: false }),
    ("_FALLBACK_RULES[8][1]", Pat { pattern: "\\bAIza[0-9A-Za-z_\\-]{35}\\b", flags: 32, bytes: false }),
    ("_FALLBACK_RULES[9][1]", Pat { pattern: "\\b(?:sk|rk)_live_[0-9A-Za-z]{20,}\\b", flags: 32, bytes: false }),
    ("_FALLBACK_RULES[10][1]", Pat { pattern: "\\beyJ[A-Za-z0-9_\\-]{10,}\\.eyJ[A-Za-z0-9_\\-]{10,}\\.[A-Za-z0-9_\\-]{10,}", flags: 32, bytes: false }),
    ("_FALLBACK_RULES[11][1]", Pat { pattern: "(?i)[a-z][a-z0-9+.\\-]{1,20}://[^\\s:/@\\\"'\\\\]{1,64}:([^\\s@/\\\"'\\\\<>{}]{3,128})@", flags: 34, bytes: false }),
    ("_FALLBACK_RULES[12][1]", Pat { pattern: "(?i)(?:password|passwd|pwd|secret)[\\\"']?[ \\t]{0,3}[:=][ \\t]{0,3}(?:\\\"([^\\\"\\s]{4,200})\\\"|'([^'\\s]{4,200})'|([^\\s\\\"'`]{4,200})(?=[\\r\\n]|$))", flags: 34, bytes: false }),
    ("_FALLBACK_RULES[13][1]", Pat { pattern: "(?<![0-9A-Za-z_.\\-])([0-9]{29})(?![0-9A-Za-z_\\-]|\\.[0-9])", flags: 32, bytes: false }),
    ("_FALLBACK_RULES[14][1]", Pat { pattern: "(?<![0-9A-Za-z_.\\-])([0-9]{16}|[0-9]{4}[ \\-][0-9]{4}[ \\-][0-9]{4}[ \\-][0-9]{4})(?![0-9A-Za-z_\\-]|\\.[0-9])", flags: 32, bytes: false }),
    ("_FALLBACK_RULES[15][1]", Pat { pattern: "(?<![0-9A-Za-z_.\\-])([0-9]{12}|[0-9]{4}[ \\-][0-9]{4}[ \\-][0-9]{4})(?![0-9A-Za-z_\\-]|\\.[0-9])", flags: 32, bytes: false }),
    ("_FALLBACK_PLACEHOLDERS", Pat { pattern: "(?i)^(null|none|true|false|password|secret|changeme|example|x+|\\*+|<[^>]*>|\\[REDACTED:[^\\]]*\\]|9007199254740991|9007199254740992|4503599627370496)$", flags: 34, bytes: false }),
    ("_FALLBACK_PW_PLACEHOLDERS", Pat { pattern: "(?i)^(null|none|nil|true|false|undefined|empty|string|required|optional|changeme|change_me|password|passwd|secret|example|placeholder|redacted|(your|my)[_-]?(password|passwd|pass|secret|token|key|api[_-]?key|value)|x+|\\*+|\\.+|<[^>]*>)$", flags: 34, bytes: false }),
    ("_FALLBACK_URL_PLACEHOLDERS", Pat { pattern: "(?i)^(password|passwd|pass|pwd|secret|changeme|change_me|example|placeholder|redacted|(your|my)[_-]?(password|passwd|pass|secret|token|key|api[_-]?key|value)|x+|\\*+|\\.+)$", flags: 34, bytes: false }),
    ("_FALLBACK_VARREF", Pat { pattern: "^(\\$\\{[^}]*\\}|\\$[A-Z_][A-Z0-9_]*|\\$\\([^)]*\\)|\\{\\{.*\\}\\}|%\\([^)]*\\)s)$", flags: 32, bytes: false }),
    ("_FALLBACK_CODE", Pat { pattern: "(?i)[:=][ \\t]{0,3}([a-z_][a-z_.]*(\\([^()\"']*\\)[);,]*|[);,]+)|\\$[0-9]+)[\\r\\n]?$", flags: 34, bytes: false }),
    ("_FALLBACK_URLVAR", Pat { pattern: "^\\$[A-Z_][A-Z0-9_]*$", flags: 32, bytes: false }),
    ("_FALLBACK_PWD", Pat { pattern: "^PWD=(?:~|/)[A-Za-z0-9_.\\-/~]*$", flags: 32, bytes: false }),
    ("_PWD_LINE_START", Pat { pattern: "(?:^|\\n)(?:export[ \\t]+|declare -x[ \\t]+)?(?:OLD)?$", flags: 32, bytes: false }),
    ("_PII_RX['et-phone']", Pat { pattern: "(?<![0-9A-Za-z_.+\\-])((?:(?:\\+|00)251|\\(\\+?251\\)|251)[ \\-]?[79](?:[ \\-]?[0-9]){8}|0[79](?:[ \\-]?[0-9]){8})(?![0-9A-Za-z_\\-]|\\.[0-9])", flags: 32, bytes: false }),
    ("_PII_RX['et-tin']", Pat { pattern: "(?i:\\b(?:tin(?:[ _\\-]?(?:no|num|number))?|tax[ _\\-]?(?:payer[ _\\-]?)?(?:id|number|no|identification(?:[ _\\-]?(?:no|number))?|registration(?:[ _\\-]?(?:no|number))?))\\b)[\\\"']?[^0-9A-Za-z\\n]{0,15}(?:(?:is|was|number|no|num|nr)[^0-9A-Za-z\\n]{1,5})?((?:[0-9][ \\-]?){9}[0-9])(?![0-9A-Za-z_\\-]|\\.[0-9])", flags: 32, bytes: false }),
    ("_PII_RX['bank-account']", Pat { pattern: "(?i:\\b(?:bank[ _\\-]?(?:account|acct|acc)(?:[ _\\-]?(?:no|num|number))?|(?:account|acct|acc|a/c)[ _\\-]?(?:no|num|number)|(?:account|acct|a/c)[ _]?#))\\.?[\\\"']?[^0-9A-Za-z\\n]{0,15}(?:(?:is|was|number|no|num|nr)[^0-9A-Za-z\\n]{1,5})?([0-9](?:[ \\-]?[0-9]){7,17})(?![0-9A-Za-z_\\-]|\\.[0-9])", flags: 32, bytes: false }),
    ("_PII_RX['passport-number']", Pat { pattern: "(?i:\\bpassport(?:[ _\\-]?(?:no|num|number|id|#))?)\\.?[\\\"']?[^0-9A-Za-z\\n]{0,15}(?:(?:is|was|number|no|num|nr)[^0-9A-Za-z\\n]{1,5})?([A-Za-z]{1,2}[0-9]{6,9})(?![0-9A-Za-z_\\-])", flags: 32, bytes: false }),
    ("_PII_RX['email-address']", Pat { pattern: "(?<![A-Za-z0-9._%+\\-])([A-Za-z0-9](?:[A-Za-z0-9._%+\\-]{0,62}[A-Za-z0-9_%+\\-])?@(?:[A-Za-z0-9](?:[A-Za-z0-9\\-]{0,61}[A-Za-z0-9])?\\.)+[A-Za-z]{2,24})(?![A-Za-z0-9\\-]|\\.[A-Za-z0-9])", flags: 32, bytes: false }),
    ("_PII_RX['credit-card']", Pat { pattern: "(?<![0-9A-Za-z_.+\\-])([0-9]{13,19}|[0-9]{4}(?:[ \\-][0-9]{4}){2,3}(?:[ \\-][0-9]{1,3})?|[0-9]{4}[ \\-][0-9]{6}[ \\-][0-9]{4,5})(?![0-9A-Za-z_\\-]|\\.[0-9])", flags: 32, bytes: false }),
    ("_PII_RX['iban']", Pat { pattern: "(?<![0-9A-Za-z_])([A-Z]{2}[0-9]{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?)(?![0-9A-Za-z_])", flags: 32, bytes: false }),
    ("_PII_RX['person-name']", Pat { pattern: "(?i:\\b(?:full|first|last|middle|given|family|sur|maiden|father'?s?|grand[ _\\-]?father'?s?|mother'?s?|person|customer|applicant|citizen|holder|account[ _\\-]?holder|resident|beneficiary|patient|employee|student)[ _\\-]?name)[\\\"']?[ \\t]{0,3}[:=][ \\t]{0,3}[\\\"']?((?:[A-Z][a-z'\\-]{1,30}|[\\u1200-\\u137F]{2,30})(?: (?:[A-Z][a-z'\\-]{1,30}|[\\u1200-\\u137F]{2,30})){0,4})(?![A-Za-z\\u1200-\\u137F])", flags: 32, bytes: false }),
    ("_EMAIL_NOREPLY", Pat { pattern: "(?i)^(?:no-?reply|do-?not-?reply|bounces?)(?:[+._\\-].*)?$", flags: 34, bytes: false }),
    ("_URL_USER_BEFORE", Pat { pattern: "(?i)(?<![A-Za-z0-9+.\\-])(?:ssh|sftp|scp|git|git\\+ssh|rsync|rediss?|amqps?|mongodb(?:\\+srv)?|postgres(?:ql)?|mysql|mariadb|ftps?|smb|ldaps?|smtps?|imaps?|nats|mqtts?|kafka)://$", flags: 34, bytes: false }),
    ("_SSH_BEFORE", Pat { pattern: "(?:^|[\\s;&|(`$])(?:ssh|sftp|mosh|ssh-copy-id)[ \\t]+(?:-[A-Za-z0-9]+(?:[ \\t]+[^\\s\\-]\\S*)?[ \\t]+)*$", flags: 32, bytes: false }),
    ("_REMOTE_PATH_AFTER", Pat { pattern: ":(?:~|/|\\./|[A-Za-z0-9._\\-]+/)", flags: 32, bytes: false }),
    ("_COPY_COMMAND", Pat { pattern: "(?:^|[\\s;&|(`$])(?:scp|rsync|sftp|git|rclone|borg|restic)(?=\\s)", flags: 32, bytes: false }),
    ("_TIME_AFTER", Pat { pattern: ":[0-5][0-9]", flags: 32, bytes: false }),
    ("_DATE_AND_HOUR", Pat { pattern: "^[0-3][0-9][ \\-][0-3][0-9][ \\-](?:19|20)[0-9]{2}[ \\-][0-2][0-9]$", flags: 32, bytes: false }),
    ("_AUDIT_ASSIGN", Pat { pattern: "(?i)(?<![A-Za-z0-9])([A-Za-z0-9_.\\-]*(?:pass(?:word|wd|phrase)?|pwd|secret|token|api[_.\\-]?key|access[_.\\-]?key|private[_.\\-]?key|credentials?|auth[_.\\-]?key|client[_.\\-]?secret|signing[_.\\-]?key|encryption[_.\\-]?key|master[_.\\-]?key)[A-Za-z0-9_.\\-]*)[\\\"']?[ \\t]{0,3}[:=][ \\t]{0,3}[\\\"']?((?:(?!(?:\\\\[nrt])+(?:[A-Za-z_][\\w.\\-]*[ \\t]{0,3}[:=]|[\\s\\\"'`]|$))[^\\s\\\"'`]){6,200})", flags: 34, bytes: false }),
    ("_AUDIT_KEY_SKIP", Pat { pattern: "(?i)(tokens|count|max|min|limit|budget|usage|type|method|policy|length|url|uri|endpoint|file|path|dir|name|header|expir|ttl|timeout|enabled|required|field|label|hint|reset|rule|strength|regex|pattern|mode|kind|format)", flags: 34, bytes: false }),
    ("_AUDIT_CLI", Pat { pattern: "(?:(?<=\\s)-p|--password[= ]|\\b(?:PGPASSWORD|MYSQL_PWD|REDISCLI_AUTH)=|\\bsshpass\\s+-p\\s*)['\\\"]?([^\\s'\\\"]{4,200})", flags: 32, bytes: false }),
    ("_AUDIT_BASIC", Pat { pattern: "(?<=\\s)(?:-u|--user)\\s+['\\\"]?(?!\\+)[^\\s:'\\\"@]{1,64}:([^\\s'\\\"@]{4,200})", flags: 32, bytes: false }),
    ("_AUDIT_TOKEN", Pat { pattern: "(?<![A-Za-z0-9+/_\\-.~])([A-Za-z0-9+_\\-~]{24,100}={0,2})(?![A-Za-z0-9+/=_\\-.~])", flags: 32, bytes: false }),
    ("_WORDISH", Pat { pattern: "[a-z]{4,}|[A-Z][a-z]{3,}", flags: 32, bytes: false }),
    ("_AUDIT_NAME_PREFIX", Pat { pattern: "^[A-Za-z_][A-Za-z0-9_.\\-]{0,63}[=:]", flags: 32, bytes: false }),
    ("_AUDIT_TOKEN_SKIP", Pat { pattern: "(?i)^(toolu_|srvtoolu_|msg_|req_|call_|chatcmpl-|file_|sha\\d+-|run_|resp_|thread_|asst_|org-|user_|sess_|evt_|[0-9a-f-]+$)", flags: 34, bytes: false }),
    ("_AUDIT_UUIDISH", Pat { pattern: "[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-", flags: 32, bytes: false }),
    ("_AUDIT_CODEISH", Pat { pattern: "^(?:[A-Za-z_][A-Za-z0-9_]*\\.)+[A-Za-z_][A-Za-z0-9_]*[();,]*$|.*\\(|^[A-Za-z_]+[;,]$|^[A-Za-z_][A-Za-z0-9_.]*\\[", flags: 32, bytes: false }),
    ("_AUDIT_WORDS", Pat { pattern: "^[A-Za-z]+(?:[_.\\-][A-Za-z]+)*$", flags: 32, bytes: false }),
    ("_AUDIT_TEMPLATE", Pat { pattern: "^\\{[^{}\\s]*\\}$", flags: 32, bytes: false }),
    ("_AUDIT_PATH", Pat { pattern: "^(?:~|\\.{1,2})?(?:/[A-Za-z0-9_.\\-]+)+/?$", flags: 32, bytes: false }),
    ("_AUDIT_NOT_SECRET", Pat { pattern: "(?i)^(?:sha-?(?:1|224|256|384|512)|sha3-(?:224|256|384|512)|md5|argon2(?:id|i|d)?|pbkdf2(?:[-_]?(?:hmac[-_]?)?sha\\d+)?|hmac[-_]?sha\\d+|[hrep]s(?:256|384|512)|aes[-_]?(?:128|192|256)(?:[-_](?:gcm|cbc|ctr|ecb))?|rsa[-_]?(?:1024|2048|3072|4096)|ed25519|x25519|secp256[kr]1|base(?:64(?:url)?|32|58)|utf-?(?:8|16)|latin-?1|oauth2|(?:[\\^~]|[<>]=?)?v?\\d+(?:\\.\\d+){1,3}(?:[-+](?:rc|alpha|beta|dev|pre|post|build|snapshot)?\\.?\\d{0,4})?|\\d{4}-\\d{2}-\\d{2}(?:[t_]\\d{2}:\\d{2}(?::\\d{2})?(?:\\.\\d+)?(?:z|[+-]\\d{2}:?\\d{2})?)?|lambda:?|[:@][a-z]+(?:_[a-z]+)*|#\\{[a-z_]+(?:\\.[a-z_]+)*\\}?|[a-z_][a-z0-9_.]*\\()$", flags: 34, bytes: false }),
    ("_FALLBACK_NOT_SECRET", Pat { pattern: "(?i)^[^:=]*[:=][ \\t]{0,3}(?:sha-?(?:1|224|256|384|512)|sha3-(?:224|256|384|512)|md5|argon2(?:id|i|d)?|pbkdf2(?:[-_]?(?:hmac[-_]?)?sha\\d+)?|hmac[-_]?sha\\d+|[hrep]s(?:256|384|512)|aes[-_]?(?:128|192|256)(?:[-_](?:gcm|cbc|ctr|ecb))?|rsa[-_]?(?:1024|2048|3072|4096)|ed25519|x25519|secp256[kr]1|base(?:64(?:url)?|32|58)|utf-?(?:8|16)|latin-?1|oauth2|(?:[\\^~]|[<>]=?)?v?\\d+(?:\\.\\d+){1,3}(?:[-+](?:rc|alpha|beta|dev|pre|post|build|snapshot)?\\.?\\d{0,4})?|\\d{4}-\\d{2}-\\d{2}(?:[t_]\\d{2}:\\d{2}(?::\\d{2})?(?:\\.\\d+)?(?:z|[+-]\\d{2}:?\\d{2})?)?|lambda:?|[:@][a-z]+(?:_[a-z]+)*|#\\{[a-z_]+(?:\\.[a-z_]+)*\\}?|[a-z_][a-z0-9_.]*\\()[\\r\\n]?$", flags: 34, bytes: false }),
    ("_AUDIT_PHRASE", Pat { pattern: "(?i)(?<![A-Za-z0-9])([A-Za-z0-9_.\\-]*(?:pass(?:word|wd|phrase)|pwd|secret|mnemonic|(?:seed|recovery)[_-]?phrase)[A-Za-z0-9_.\\-]*)[\\\"']?[ \\t]{0,3}[:=][ \\t]{0,3}([\\\"'])((?-i:[a-z]+(?: [a-z]+){2,23}))\\2", flags: 34, bytes: false }),
    ("_AUDIT_YAML_BLOCK", Pat { pattern: "(?im)^([ \\t]*)(?:- )?[\\\"']?([A-Za-z0-9_.\\-]*(?:pass(?:word|wd|phrase)?|pwd|secret|token|api[_.\\-]?key|access[_.\\-]?key|private[_.\\-]?key|credentials?|auth[_.\\-]?key|client[_.\\-]?secret|signing[_.\\-]?key|encryption[_.\\-]?key|master[_.\\-]?key)[A-Za-z0-9_.\\-]*)[\\\"']?:[ \\t]*[>|][+\\-]?[0-9]?[ \\t]*\\r?\\n\\1[ \\t]+(\\S{6,200})[ \\t]*\\r?$", flags: 42, bytes: false }),
    ("_AUDIT_NEXT_LINE", Pat { pattern: "(?im)^[ \\t>*\\-#]*(?:pass(?:word|phrase)|passwd)[ \\t]*:[ \\t]*\\r?\\n[ \\t]*(\\S{6,200})[ \\t]*\\r?$", flags: 42, bytes: false }),
    ("_AUDIT_COOKIE", Pat { pattern: "(?i)(?:\\b(?:set-cookie|cookie)[\\\"']?[ \\t]*:|(?<=\\s)(?:-b|--cookie)[ \\t])[ \\t]*[\\\"']?([^\\r\\n\\\"']{8,4000})", flags: 34, bytes: false }),
    ("_COOKIE_PAIR", Pat { pattern: "(?:^|;)[ \\t]*([A-Za-z0-9_.\\-]{1,64})=([^;\\s\\\"']{16,2000})", flags: 32, bytes: false }),
    ("_COOKIE_NAME", Pat { pattern: "(?i)sess|sid$|auth|token|jwt|csrf|xsrf|login|remember|secret", flags: 34, bytes: false }),
    ("_AUDIT_BEARER", Pat { pattern: "(?i)\\bauthorization[\\\"']?[ \\t]*[:=][ \\t]*[\\\"']?(?:bearer|token|apikey|api-key)[ \\t]+([^\\s\\\"'`,;]{8,400})", flags: 34, bytes: false }),
    ("_AUDIT_FLAG", Pat { pattern: "(?<=\\s)--(?:token|api-?key|api-token|access-token|auth-token|client-secret|secret-key)(?:=|[ \\t]+)['\\\"]?([^\\s'\\\"]{6,200})", flags: 32, bytes: false }),
    ("_AUDIT_XML", Pat { pattern: "(?i)<([A-Za-z0-9_.\\-:]{0,60}(?:pass(?:word|wd|phrase)?|pwd|secret|token|api[_.\\-]?key|access[_.\\-]?key|private[_.\\-]?key|credentials?|auth[_.\\-]?key|client[_.\\-]?secret|signing[_.\\-]?key|encryption[_.\\-]?key|master[_.\\-]?key)[A-Za-z0-9_.\\-]{0,60})>([^<>\\s]{6,200})</", flags: 34, bytes: false }),
    ("_AUDIT_XML_ATTR", Pat { pattern: "(?i)\\b(?:key|name)=[\\\"']([^\\\"'<>]{0,60}(?:pass(?:word|wd|phrase)?|pwd|secret|token|api[_.\\-]?key|access[_.\\-]?key|private[_.\\-]?key|credentials?|auth[_.\\-]?key|client[_.\\-]?secret|signing[_.\\-]?key|encryption[_.\\-]?key|master[_.\\-]?key)[^\\\"'<>]{0,60})[\\\"'][ \\t]+value=[\\\"']([^\\\"'<>]{6,200})[\\\"']", flags: 34, bytes: false }),
    ("_AUDIT_PROSE", Pat { pattern: "(?i)\\b(pass(?:word|phrase|code)|pwd|secret|token|api[ _\\-]?key)[ \\t]+(?:is|was)[ \\t]+[\\\"'`]?([^\\s\\\"'`]{6,200})", flags: 34, bytes: false }),
    ("_PROSE_UNIT_AFTER", Pat { pattern: "[ \\t]+(?:characters?|chars|bytes?|bits?|digits?|seconds?|minutes?|hours?|days?|tokens|long)\\b", flags: 32, bytes: false }),
    ("_PROSE_PART", Pat { pattern: "[-_/.]", flags: 32, bytes: false }),
    ("_BOUNDARY", Pat { pattern: "boundary=\"?([^\";]+)\"?", flags: 34, bytes: false }),
    ("_BASE64_TRANSFER", Pat { pattern: "(?im)^content-transfer-encoding:\\s*base64", flags: 10, bytes: true }),
    ("_MULTIPART_PART", Pat { pattern: "Content-Disposition:([^\\r\\n]*)\\r?\\n(?:[^\\r\\n]+\\r?\\n)*?Content-Type:\\s*([\\w.+\\-]+/[\\w.+\\-]+)", flags: 2, bytes: true }),
    ("_FILENAME", Pat { pattern: "filename=\"([^\"\\r\\n]{0,200})\"", flags: 2, bytes: true }),
    ("_REQUEST_ID", Pat { pattern: "^\\d{13}-[0-9a-f]{8}$", flags: 32, bytes: false }),
    ("_AFFINITY_KEY", Pat { pattern: "\"messages\"\\s*:\\s*\\[", flags: 0, bytes: true }),
    ("_JSON_TOKEN", Pat { pattern: "\"[^\"\\\\]*(?:\\\\(?:.|\\Z)[^\"\\\\]*)*(?:\"|\\Z)|[{}\\[\\]]", flags: 16, bytes: true }),
];
