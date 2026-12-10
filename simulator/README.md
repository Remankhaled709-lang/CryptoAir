# CryptoAir – OMNeT++ Simulation (C++)  v3

محاكاة لنفس فكرة المشروع، **بالأرقام الحرفية اللي في ملف المشروع** (Adam): الحكومة بتوقّع الباسبور بـ **RSA**، المطار بيتأكد منه، المسافر بيثبت إنه صاحبه بـ **Schnorr Zero-Knowledge**، المطار بيوقّع التذكرة بـ **ElGamal**، و**الـ Airline (بوابة الصعود)** هي اللي بتتحقق من توقيع المطار.

## الأرقام (الوضع الافتراضي `specNumbers = true`)
| Step | الأرقام |
|---|---|
| 1 RSA – الحكومة | p=5, q=11, n=55, φ=40, e=3, d=27 ، H=19 ← **S = 19^27 mod 55 = 24** |
| 2 RSA – المطار | **H' = 24^3 mod 55 = 19** ← H = H' ← الباسبور سليم |
| 3 Schnorr | p=23, q=11, g=2, x=4, y=16 ، r=3 ← t=8 ، c=5 ← **s=(3+5·4) mod 11 = 1** ← g^s = 2 = 8·16^5 mod 23 |
| 4 ElGamal – المطار | p=23, g=2, X=6, Y=18 ، H=10, k=7 ← **r=13, k⁻¹=19, s=6** |
| 5 ElGamal – Airline | g^H = 2^10 = 12 ، Y^r·r^s = 18^13·13^6 = 2·6 = **12** ← التذكرة سليمة |

> الـ H=19 و H=10 "مفترضين" لباسبور/تذكرة Adam بالظبط (زي المطلوب في الملف). أي نص تاني (باسبور أو تذكرة معدّلة) بياخد hash حقيقي (SHA-256) **مضمون إنه مختلف**، فالتعديل بيتكشف دايمًا.
> الأرقام صغيرة للتعليم فقط (مش أمان حقيقي). مع n=55 أي hash عشوائي ممكن يتصادف بنسبة ~1/55، وده سبب ضمان الاختلاف في الكود.

## الملفات
| ملف | الوظيفة |
|---|---|
| `Crypto.h` | SHA-256 و RSA و Schnorr و ElGamal + `namespace edu` (أرقام الملف) |
| `Protocol.h` | الرسالة المشتركة + دوال الطباعة + دوال الـ hash |
| `Government.cc` | يوقّع الباسبور (RSA) |
| `Passenger.cc` | يطلب الباسبور، يدخل الـ e-Gate، يعمل ZKP، ويقدّم التذكرة للـ Airline |
| `AirportGate.cc` | يفحص الصلاحية + RSA + ZKP، ثم يوقّع التذكرة (ElGamal) — **ما بيتحققش منها** |
| `Airline.cc` | **جديد**: يتحقق من توقيع المطار بالـ public key بس ويقرر الصعود |
| `CryptoAirNetwork.ned` / `omnetpp.ini` | الشبكة + الإعدادات + السيناريوهات |
| `crypto_selftest.cpp` + `Protocol_text.h` | اختبار الـ crypto لوحده (من غير OMNeT++) |

## الخطوات في الـ log
0 المفاتيح ← 1 المسافر يطلب باسبور ← 2 الحكومة توقّع (RSA) ← 3 المسافر يوصل الـ e-Gate ← 4 المطار: الصلاحية + RSA + صحة y ← 5 ZKP (Commit/Challenge/Response/Verify) ← 6 المطار يوقّع التذكرة (ElGamal) ← 7 الـ Airline يتحقق ويطبع **FINAL DECISION**.

## السيناريوهات (Configs)
- `HonestPassenger` : كل حاجة سليمة ← **APPROVED TO BOARD**
- `ForgedPassport`  : تعديل في الباسبور (A5520194 ← A5520195) ← يترفض في RSA (H ≠ H')
- `Impostor`        : باسبور حقيقي بس x غلط ← يترفض في ZKP (g^s ≠ t·y^c)
- `ExpiredPassport` : باسبور منتهي ← يترفض في فحص التاريخ
- `TamperedTicket`  : **جديد** — تغيير المقعد بعد توقيع المطار ← الـ Airline يرفض (ElGamal)
- `RealisticSizes`  : نفس البروتوكول بمفاتيح عشوائية ~62 bit وSHA-256 حقيقي (`specNumbers = false`)

## ملاحظة أمان
الـ log هنا بيطبع الأسرار (d, X, x, k) **للشرح التعليمي فقط** (عليها علامة "secret"). لكن **ما فيش أي رسالة بتتبعت بين الـ modules فيها سر**: x و X و d بيفضلوا جوه الـ module بتاعهم.

## التشغيل من OMNeT++ IDE
1. `File > New > OMNeT++ Project…` ← Empty project (اسمه CryptoAirSim)
2. انسخي كل الملفات (`.h` `.cc` `.ned` `.ini`، من غير `crypto_selftest.cpp`) جوه المشروع
3. `Project > Build All` (Ctrl+B)
4. كليك يمين على `omnetpp.ini` ← `Run As > OMNeT++ Simulation`، واختاري الـ Config
5. في Qtenv: اضغطي على `CryptoAirNetwork` عشان تشوفي الـ log، واستخدمي **Step**.

## سطر الأوامر
```
opp_makemake -f --deep -o CryptoAir
make
./CryptoAir -u Cmdenv -c HonestPassenger omnetpp.ini
```

## اختبار الـ crypto لوحده
```
g++ -std=c++17 crypto_selftest.cpp -o selftest && ./selftest
```
