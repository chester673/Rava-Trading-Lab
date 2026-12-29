# Backend MVP

این Backend سبک با **Python، FastAPI و SQLite** به قرارداد Strategy Specification v1 و Backtest Engine موجود متصل می‌شود. اجرای بک‌تست در MVP به‌صورت هم‌زمان (synchronous) انجام می‌شود و گزارش کامل در SQLite ذخیره می‌گردد.

## نصب و اجرا

از ریشه مخزن:

```bash
python -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements-dev.txt
uvicorn backend.app.main:app --reload
```

برای تغییر محل دیتابیس:

```bash
RAVA_DB_PATH=/var/lib/rava/backend.sqlite3 uvicorn backend.app.main:app
```

این Backend فقط SQLite فایل‌محور را پشتیبانی می‌کند؛ پیکربندی `:memory:` عمداً رد می‌شود، چون repository برای هر عملیات connection جداگانه باز می‌کند و دیتابیس in-memory بین connectionها پایدار نیست.

## محدودیت منابع

برای جلوگیری از ورود درخواست‌های بزرگ پیش از parse و اجرای Backtest Engine، دو محدودیت قابل تنظیم وجود دارد:

```bash
RAVA_MAX_REQUEST_BYTES=1048576 \
RAVA_MAX_BARS=10000 \
uvicorn backend.app.main:app
```

مقدار پیش‌فرض body برابر ۱ MiB و مقدار پیش‌فرض داده تاریخی برابر ۱۰٬۰۰۰ bar است. در تست‌ها می‌توان این مقادیر را با `create_app(..., max_request_bytes=..., max_bars=...)` تنظیم کرد.

مستندات تعاملی در `http://127.0.0.1:8000/docs` در دسترس است.

## API

- `POST /api/v1/strategies`: دریافت و اعتبارسنجی مستقیم Strategy Specification v1 و ذخیره آن.
- `GET /api/v1/strategies`: فهرست استراتژی‌های ذخیره‌شده.
- `GET /api/v1/strategies/{id}`: دریافت یک استراتژی با شناسه رکورد SQLite.
- `POST /api/v1/backtests`: دریافت `strategy_id`، آرایه کامل میله‌های تاریخی، `cost_model` صریح، `initial_balance` و اختیاری `point_size`/`split_timestamp`؛ سپس اجرای Backtest Engine و ذخیره گزارش.
- `GET /api/v1/backtests/{id}`: دریافت وضعیت، ورودی و گزارش یا خطای اجرای بک‌تست.

هزینه‌های معامله، مشخصات قرارداد، spread، slippage، commission و داده تاریخی باید در درخواست صریحاً ارسال شوند. Backend هیچ هزینه یا مشخصه‌ای را برای XAUUSD یا نماد دیگری حدس نمی‌زند.

## تست

```bash
pytest -q
```

تست‌های `tests/backend/test_api.py` تمام endpointهای MVP، اعتبارسنجی، خطاهای 404/422/413/500، ذخیره گزارش موفق، ثبت اجرای ناموفق، exception غیرمنتظره، پایداری SQLite فایل‌محور و محدودیت منابع را پوشش می‌دهند.

## مرزهای امنیتی و معماری

این MVP به حساب معاملاتی، MT5، Trading Gateway یا هیچ broker API متصل نمی‌شود و هیچ سفارش واقعی یا آزمایشی ارسال نمی‌کند. Strategy Specification و Backtest Engine فعلی تنها از داده تاریخی ارسالی استفاده می‌کنند. کلیدها و اطلاعات حساس در کد یا SQLite ذخیره نمی‌شوند. اجرای بک‌تست در این نسخه synchronous است؛ احراز هویت/مجوز، صف اجرای غیرهم‌زمان و migration رسمی همچنان برای نسخه‌های بعدی باقی مانده‌اند. exceptionهای غیرمنتظره در log سرور ثبت می‌شوند، اما API فقط پیام عمومی و شناسه بک‌تست را برمی‌گرداند و آن رکورد را `failed` می‌کند.
