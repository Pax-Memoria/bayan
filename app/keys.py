"""مفاتيح API من اللوحة، للمدير وحده.

المفتاح المحفوظ من اللوحة يتقدّم على قيمة .env، فيبدّل المدير مفتاحاً
منتهياً دون دخول إلى الخادم. يُحفظ في قاعدة بيان (الجدول api_keys) على
الخادم نفسه الذي يحمل .env، فلا يزيد التعرّض عمّا هو؛ ولا يُعرض في اللوحة
بعد حفظه إلا آخر أربعة أحرف. كل حفظ أو مسح يُسجَّل في سجلّ الإجراءات باسم
المفتاح لا بقيمته.

ليست هنا مفاتيح يحتاج تغييرها إلى إعادة تشغيل (رمز تيليغرام يسجَّل webhook
عند الإقلاع، وسرّ Meta يُستعمل في التحقق من التوقيع): تبقى في .env.

API keys from the dashboard, for the admin only.

A key saved from the dashboard takes precedence over the .env value, so the
admin can replace an expired key without logging in to the server. It is
kept in Bayan's database (the api_keys table) on the same server that holds
.env, so the exposure does not grow; and after saving only its last four
characters are shown. Every save or clear goes to the audit log with the
key's name, never its value.

Keys whose change needs a restart are not here (the Telegram token registers
the webhook at startup, and the Meta app secret verifies signatures): they
stay in .env.
"""
import logging
import os
import re
import time

from anthropic import (APIError, Anthropic, AuthenticationError, BadRequestError,
                       PermissionDeniedError)

from . import brain, config, store

log = logging.getLogger("keys")

# المفاتيح المتاحة من اللوحة: (العربية، الإنجليزية)، وما يُعاد ضبطه بعد التغيير
# The keys available from the dashboard: (Arabic, English), and what is reset
# after a change
KEYS: dict[str, dict] = {
    "ANTHROPIC_API_KEY": {
        "label": ("مفتاح Claude (Anthropic)", "Claude (Anthropic) API key"),
        "apply": brain.reset_client,
    },
    "GEMINI_API_KEY": {"label": ("مفتاح Gemini", "Gemini API key")},
    "VOYAGE_API_KEY": {"label": ("مفتاح Voyage (المتجهات)", "Voyage API key (vectors)")},
    "LOCAL_LLM_KEY": {"label": ("مفتاح النموذج المحلي", "Local model key")},
    "MESSENGER_PAGE_TOKEN": {
        "label": ("رمز صفحة فيسبوك (ماسنجر والتعليقات)",
                  "Facebook page token (Messenger and comments)"),
    },
    "WHATSAPP_TOKEN": {"label": ("رمز واتساب", "WhatsApp token")},
    # دخول Google إلى اللوحة: يُقرآن عند كل طلب، فيعملان فوراً بلا إعادة تشغيل
    # Google sign-in to the dashboard: read on every request, so they work at
    # once without a restart
    "GOOGLE_CLIENT_ID": {"label": ("معرّف عميل Google (دخول اللوحة)",
                                   "Google client ID (dashboard sign-in)")},
    "GOOGLE_CLIENT_SECRET": {"label": ("سرّ عميل Google (دخول اللوحة)",
                                       "Google client secret (dashboard sign-in)")},
}
MAX_LEN = 1024
TEST_TIMEOUT = 10  # ثوانٍ / seconds
_VALID = re.compile(r"^[\x21-\x7e]{8,%d}$" % MAX_LEN)

# قيم .env كما قرأها config عند الإقلاع، ليعود إليها المفتاح حين يُمسح من اللوحة
# The .env values as config read them at startup, for a key to fall back to
# when cleared from the dashboard
ENV_VALUES: dict[str, str] = {name: getattr(config, name, "") for name in KEYS}


def valid(value: str) -> bool:
    """مفتاح: أحرف ASCII مطبوعة بلا مسافات، من 8 أحرف. A key: printable ASCII
    without spaces, 8 characters or more."""
    return bool(_VALID.match(value))


def _apply(name: str, value: str) -> None:
    setattr(config, name, value)
    hook = KEYS[name].get("apply")
    if hook:
        hook()


def apply_saved() -> int:
    """عند الإقلاع: المفاتيح المحفوظة في القاعدة تحلّ محل قيم .env.
    At startup: the keys saved in the database replace the .env values."""
    n = 0
    for row in store.api_keys():
        if row["name"] in KEYS and row["value"]:
            _apply(row["name"], row["value"])
            n += 1
    return n


class KeyRefused(Exception):
    """المزوّد لا يقبل المفتاح. reason: rejected أو workspace.
    The provider does not accept the key. reason: rejected or workspace."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def try_key(name: str, value: str) -> bool:
    """يجرّب مفتاح نموذج الإجابة بطلب قائمة النماذج، فلا يولّد نصاً. True إن قُبل
    أو كان لخدمة لا تُجرَّب، وFalse إن تعذّرت التجربة، وKeyRefused إن رُفض.

    Test the answer model's key by asking for the list of models, which
    generates no text. True if it is accepted or belongs to a service that is
    not tested, False if the test could not be made, KeyRefused if refused.
    """
    if name != "ANTHROPIC_API_KEY":
        return True
    try:
        Anthropic(api_key=value, timeout=TEST_TIMEOUT, max_retries=0).models.list(limit=1)
    except (AuthenticationError, PermissionDeniedError) as exc:
        raise KeyRefused("rejected") from exc
    except APIError as exc:
        # مفتاح نطاقه المنظمة كلها يحتاج رأساً يسمّي مساحة العمل، وبيان لا يرسله
        # A key scoped to the whole organization needs a header that names the
        # workspace, and Bayan does not send one
        if isinstance(exc, BadRequestError) and "workspace" in str(exc).lower():
            raise KeyRefused("workspace") from exc
        log.warning("تعذّرت تجربة المفتاح %s: %s", name, type(exc).__name__)
        return False
    return True


def set_key(name: str, value: str, by: str) -> bool:
    """يحفظ المفتاح بعد تجربته. False إن حُفظ وتعذّرت تجربته؛ والمرفوض لا يُحفظ.
    Save the key after testing it. False if it was saved but could not be
    tested; a refused key is not saved."""
    if name not in KEYS or not valid(value):
        raise ValueError(name)
    tested = try_key(name, value)
    store.set_api_key(name, value, by)
    _apply(name, value)
    store.audit(by, "key_set", name)
    return tested


def clear_key(name: str, by: str) -> None:
    if name not in KEYS:
        raise ValueError(name)
    store.clear_api_key(name)
    _apply(name, ENV_VALUES.get(name) or os.getenv(name, ""))
    store.audit(by, "key_clear", name)


def mask(value: str) -> str:
    """آخر أربعة أحرف فقط، أو لا شيء للمفاتيح القصيرة.
    The last four characters only, or nothing for short keys."""
    return f"••••{value[-4:]}" if len(value) >= 12 else "••••"


def status() -> list[dict]:
    """حال كل مفتاح للعرض: من اللوحة أو من .env أو غير مضبوط، بلا قيمته.
    Each key's state for display: from the dashboard, from .env, or not set,
    without its value."""
    saved = {r["name"]: r for r in store.api_keys()}
    out = []
    for name, spec in KEYS.items():
        row = saved.get(name)
        env = ENV_VALUES.get(name, "")
        if row and row["value"]:
            source, value = "dashboard", row["value"]
        elif env:
            source, value = "env", env
        else:
            source, value = "none", ""
        out.append({
            "name": name, "label": spec["label"], "source": source,
            "mask": mask(value) if value else "",
            "updated": row["updated"] if row else None,
            "by": row["by"] if row else "",
        })
    return out


def now() -> float:
    return time.time()
