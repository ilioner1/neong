# تحویل توسعهٔ neong

## مبنا و هدف

آخرین تغییر اجرایی این گزارش 9874536ef4e3e854944204a1a27a50ec605abe99 است. پروژهٔ عمومی ilioner1/neong روی گوشی Android با معماری ARM64 اجرا می‌شود. هدف، استفاده از کانفیگ مستقیم کاربر با واسطهٔ MASQUE بدون نصب نرم‌افزار جدید روی سرور مقصد است. نسخهٔ تک‌مسیرهٔ مرجع [0.1.6](https://github.com/ilioner1/neong/releases/tag/neong-v0.1.6) برای مقایسه باقی مانده است.

مبنای اندروید PattNG در a9833ac19c63eecad94b9bac9ae2d95451f802e4 و مبنای هسته Aether در d58f9d568083129ce2c767c85054021eb3ee6a38 است. نسخهٔ 0.1.6 کتابخانهٔ ازپیش‌ساخته داشت. اکنون خروجی اجرایی Aether در همان کار ساخت از Rust تولید می‌شود. بخش اجرایی .text نسخهٔ کامپایل‌شده و فایل بسته‌بندی‌شده بایت به بایت مقایسه می‌شوند.

## نقشهٔ کد

| فایل | محل ادامهٔ کار |
| --- | --- |
| neong.patch | تغییرات اندروید در برابر مبنای ثابت، از جمله نام، لوگو، نسخه، UI و تست‌ها |
| neom/core.patch | ورود به neom::run در lib.rs، ثبت RTT در masque_h2 و quic، رلهٔ neom_connect و relay_counted در socks.rs |
| neom/neom.rs | candidates و open و measure برای کشف، regroup برای گروه‌بندی، run برای مدیریت کارهای همزمان، Lease برای شمارش جریان‌ها |
| neom/neom_score.rs | Samples و group و retry_delay و assignment_cost و آزمون‌های مستقل |
| neom/neom-peers.txt و neom/check-bank.py | فهرست و کنترل محدوده و یکتایی قبل از ساخت |
| neom/NeomReport.kt و neom/log-screen.patch | نمایش و اشتراک گزارش در لاگ برنامه |
| neom/verify-apk.py | کنترل مستقل APK پس از دانلود |
| prepare-branding.sh و neong-logo.webp | آماده‌سازی منابع ظاهری |
| .github/workflows/neong.yml | ساخت، تست و انتشار. دو گردش‌کار دیگر مربوط به آزمایش نخست هستند. |

بعد از اعمال پچ، در V2rayNG/app/src/main/java/com/v2ray/ang این نقاط را بررسی کنید.

- core/CoreConfigManager.kt خروجی Xray را به حامل متصل می‌کند. core/AetherCore.kt مسئول شناسهٔ neongAutomatic است.
- core/NeongMasque.kt وضعیت شبکه و فرمان اجرا را می‌سازد. core/AetherCoreManager.kt فرایند، مهلت، SOCKS و آخرین شکست را مدیریت می‌کند.
- core/CoreServiceManager.kt و vm/MainViewModel.kt مانع سنجش پینگ حین راه‌اندازی می‌شوند. ui/mobile/main/MainActivity.kt پیام خطا را نمایش می‌دهد.
- service/NetworkMonitor.kt تغییر شبکه را دنبال می‌کند. service/CoreVpnService.kt مالک رابط VPN است.
- فایل‌های identity در فضای خصوصی برنامه متعلق به Aether هستند. یک هویت در runtime بین مسیرها مشترک است. آن‌ها را در گزارش، issue یا مخزن قرار ندهید.

## آماده‌سازی و ساخت

برای اجرای کامل، در Actions گردش‌کار Build neong ARM64 را با گزینهٔ انتشار خاموش اجرا کنید. محیط مرجع Linux، Java 21، SDK 37.1، Build Tools 37.0.0 و NDK 30.0.16248370 است. برای بازسازی دستی از ریشهٔ مخزن در checkout تمیز این دستورات را اجرا کنید.

```bash
set -eu
git init mobile
git -C mobile fetch --depth 1 https://github.com/patterniha/PattNG.git a9833ac19c63eecad94b9bac9ae2d95451f802e4
git -C mobile checkout --detach FETCH_HEAD
git -C mobile apply "$PWD/neong.patch"
git -C mobile apply "$PWD/neom/log-screen.patch"
cp neom/NeomReport.kt mobile/V2rayNG/app/src/main/java/com/v2ray/ang/ui/mobile/
bash prepare-branding.sh mobile "$PWD/neong-logo.webp"
git -C mobile submodule update --init --recursive --depth 1 aether
test "$(git -C mobile/aether rev-parse HEAD)" = d58f9d568083129ce2c767c85054021eb3ee6a38
git -C mobile/aether apply "$PWD/neom/core.patch"
cp neom/neom{,_score}.rs neom/neom-peers.txt mobile/aether/aether/src/
python3 neom/check-bank.py neom/neom-peers.txt
rustc --edition=2021 --test neom/neom_score.rs -o /tmp/neom-tests
/tmp/neom-tests
```

برای دریافت libv2ray.aar نسخهٔ v26.12.8 و چهار کتابخانهٔ جانبی APK مبنا 2.4.5-P81، از بلوک آغازشونده با lib= در مرحلهٔ Prepare source گردش‌کار استفاده کنید. کنترل SHA256 فایل مبنا را حذف نکنید. سپس این مراحل را انجام دهید.

```bash
sed -i 's/^ABIS="armeabi-v7a arm64-v8a x86_64"$/ABIS="arm64-v8a"/' mobile/compile-aether.sh
export NDK_HOME="$ANDROID_HOME/ndk/30.0.16248370"
bash mobile/compile-aether.sh
install -m 755 mobile/libs-aether/arm64-v8a/libaether.so mobile/V2rayNG/app/libs/arm64-v8a/libaether.so
(cd mobile/V2rayNG && ./gradlew :app:testPlaystoreDebugUnitTest :app:compilePlaystoreDebugKotlin :app:assemblePlaystoreDebug -PABI_FILTERS=arm64-v8a)
```

برای کلید پایدار، ورودی‌های محرمانهٔ NEONG_KEYSTORE_BASE64 و NEONG_KEYSTORE_PASSWORD و NEONG_KEY_PASSWORD و متغیرهای NEONG_SIGNING_ALIAS و NEONG_SIGNER_SHA256 باید از حساب مالک تنظیم شوند. وجود کلید پایدار تأیید نشده است. هیچ‌وقت فایل کلید، پسورد یا لینک خصوصی کانفیگ را در سورس عمومی نگذارید. نصب نسخهٔ متفاوت از نظر امضا ممکن است به خروجی گرفتن از پروفایل‌ها و حذف نسخهٔ قبلی نیاز داشته باشد.

## ادامهٔ کار

[شرح معماری](ARCHITECTURE.md)، [تاریخچه](CHANGELOG.md) و [آزمون‌ها](TEST_REPORT.md) را همراه این سند بخوانید. فهرست تاریخی از ilioner1/masque-socks-relay در e94225f9bb00d04a5367c2db4031975be5600df9، فایل split-upload/peers.txt آمده است. تعداد ۶۰۱ بیانگر نامزدهای شبکه است. به صورت خودکار آدرس‌های عمومی CDN به آن اضافه نکنید.

برای تشخیص دستگاهی، نوع شبکه، نسخهٔ Android، مدل گوشی و گزارش تازهٔ NEOM در زمان شکست را جمع کنید. اگر هیچ تلاشی شروع نشده ثبت هویت و اجرای باینری را بررسی کنید. اگر scanned بالا می‌رود ولی active صفر است، ۱۲ نتیجهٔ آخر را بر اساس خانواده و انتقال جدا کنید. اگر active مثبت است ولی صفحه باز نمی‌شود، پروفایل، Xray، مسیر DNS و دسترسی به مقصد را جداگانه بررسی کنید. یک trace موفق دسترسی به پروفایل را تأیید نمی‌کند. برای گزارش سرعت باید فایل و مقصد یکسان باشند و ترافیک پس‌زمینه نیز اندازه‌گیری شود.
