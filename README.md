# WebKit JSC Fuzzer Agent

## الأهداف المستهدفة

| الهدف | الملف | الثغرة |
|---|---|---|
| `uaf_butterfly` | `DFGObjectAllocationSinkingPhase.cpp:2143` | UAF — Butterfly/Array sink مفصول |
| `typedarray_oob` | `DFGSpeculativeJIT.cpp:3295` | OOB write — bounds check مفقود في Release |
| `register_overflow` | `DFGGraph.cpp:1322` | Integer overflow في حجم stack frame |
| `dataview_rab` | `FTLLowerDFGToB3.cpp:6006` | Patchpoint مع ResizableArrayBuffer |

---

## التشغيل المحلي (Ubuntu 22.04)

### 1. تثبيت المتطلبات

```bash
sudo apt-get install -y cmake ninja-build python3 python3-pip \
    libicu-dev ruby perl clang-14 llvm-14 \
    libglib2.0-dev pkg-config git

pip3 install -r requirements.txt
```

### 2. بناء WebKit مع ASan

```bash
bash build_webkit_asan.sh --jsc-only
```

البناء يستغرق **30-90 دقيقة**.

### 3. تشغيل الـ Fuzzer

```bash
# تشغيل بسيط
JSC_BINARY="./WebKitBuild/ASan/bin/jsc" python3 fuzzer_agent.py

# مع تيليجرام
JSC_BINARY="./WebKitBuild/ASan/bin/jsc" \
TG_BOT_TOKEN="123456:ABC..." \
TG_CHAT_ID="-100123456" \
python3 fuzzer_agent.py

# عدد محدد من الاختبارات
JSC_BINARY="./WebKitBuild/ASan/bin/jsc" \
python3 fuzzer_agent.py --iters 5000 --timeout 10
```

---

## GitHub Actions

### إعداد Secrets

في `Settings > Secrets and variables > Actions`:
```
TG_BOT_TOKEN  = توكن بوت تيليجرام
TG_CHAT_ID    = معرّف المحادثة
```

### التشغيل

يعمل تلقائياً كل 6 ساعات، أو يدوياً من:
`Actions > WebKit JSC Fuzzer > Run workflow`

---

## هيكل المشروع

```
webkit_fuzzer/
├── fuzzer_agent.py           # السكريبت الرئيسي
├── build_webkit_asan.sh      # بناء WebKit مع ASan
├── requirements.txt          # مكتبات Python
├── .github/
│   └── workflows/
│       └── fuzz.yml          # GitHub Actions workflow
├── corpus/                   # ملفات الاختبار (تُنشأ تلقائياً)
└── crashes/                  # الـ crashes المكتشفة
```

---

## متغيرات البيئة

| المتغير | الافتراضي | الوصف |
|---|---|---|
| `JSC_BINARY` | `./WebKitBuild/Release/bin/jsc` | مسار الـ jsc |
| `FUZZ_TIMEOUT` | `10` | ثواني لكل اختبار |
| `FUZZ_ITERS` | `0` (لانهائي) | عدد الاختبارات |
| `FUZZ_CORPUS` | `./corpus` | مجلد الـ corpus |
| `FUZZ_CRASHES` | `./crashes` | مجلد الـ crashes |
| `TG_BOT_TOKEN` | - | توكن تيليجرام |
| `TG_CHAT_ID` | - | معرّف تيليجرام |

---

## تفسير النتائج

```
[INFO] 💥 CRASH saved → crashes/crash_uaf_butterfly_20250419_123456_abc123.js
```

كل ملف crash يحتوي في رأسه:
```javascript
// Crash type : heap-use-after-free
// Return code: -6
// Target     : uaf_butterfly
// Timestamp  : 20250419_123456
```

---

## تشغيل يدوي لاختبار واحد

```bash
WEBKIT_DISABLE_SANDBOX_THIS_IS_DANGEROUS=1 \
ASAN_OPTIONS="detect_leaks=0:abort_on_error=1:symbolize=1" \
JSC_useArrayAllocationSinking=true \
JSC_useDFGJIT=true \
JSC_useFTLJIT=true \
./WebKitBuild/ASan/bin/jsc crashes/crash_uaf_butterfly_*.js
```
