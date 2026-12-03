<div dir="rtl">

# הקמת כיתת טאבלטים

עמוד אחד, מההתחלה ועד כיתה שעובדת: **קובץ מדיניות אחד ← קוד QR אחד ← סריקה**.
מכאן והלאה כל שינוי הוא פקודה אחת במחשב, או בקשה אחת מ־Claude. לא מקלידים
דבר בטאבלט ולא פותחים את מסך הניהול.

## 1. כותבים קובץ מדיניות (פעם אחת)

קובץ קצר. מה שלא כתוב בו נשאר בברירת המחדל של המכשיר. דוגמה מוכנה:
[`docs/examples/school-class-policy.json`](examples/school-class-policy.json).

```json
{
  "kiosk": {
    "mode": "MULTI_SITE",
    "sites": [
      {"label": "מעקב למידה", "url": "https://maakav-lemida.com"},
      {"label": "קידום קריאה", "url": "https://kidumlemida.com"}
    ],
    "allowedOrigins": ["https://kvofzfquirmrvuvmyceu.supabase.co"]
  },
  "systemUpdateWindow": "02:00-04:00",
  "locale": "he",
  "frp": {"accounts": ["<מזהה חשבון Google מספרי>"], "confirmed": true}
}
```

- הקיוסק ננעל מיד, אלא אם כתוב `"locked": false`.
- נעילת ה־Wi-Fi, איפוס היצרן ומצב בטוח ננעלים אוטומטית בקיוסק התלמידים.
- את כל השדות האפשריים מפרט [המדריך באנגלית](provisioning.md#the-local-policy-document).

## 2. יוצרים קוד QR (פעם אחת לכיתה)

שומרים פעם אחת את ה־PIN של המנהל במחשב. ב־Windows הפקודה שואלת את הערך ולא מציגה אותו:

```powershell
cmdkey /generic:DeviceGuard/SM-X230/admin-pin /user:deviceguard /pass
```

ואז יוצרים את קוד ה־QR. הפקודה תשאל את סיסמת ה־Wi-Fi:

```powershell
py tools\provisioning_payload.py --pilot-channel --github-release pilot-v0.6.1 --policy docs\examples\school-class-policy.json --wifi-ssid School --wifi-security-type WPA --wifi-password-prompt --locale iw_IL --time-zone Asia/Jerusalem --output $env:TEMP\class.json --qr-png $env:TEMP\class.png
```

הכלי בודק את הקובץ לפני שהוא יוצר משהו. אם יש טעות, הוא אומר איפה. קוד ה־QR
מכיל את סיסמת ה־Wi-Fi, ולכן מדפיסים אותו לכיתה ומשמידים אחרי ההקמה.

## 3. סורקים (לכל טאבלט)

1. מאפסים את הטאבלט להגדרות היצרן.
2. במסך הפתיחה מקישים שש פעמים על אותה נקודה וסורקים את הקוד.
3. הטאבלט מתחבר ל־Wi-Fi, מתקין את מעקה, נכנס לקיוסק וננעל לבד.
   מעקה שומרת את רשת ה־Wi-Fi מהקוד כרשת שלה, ולכן הטאבלט נשאר מחובר גם אחרי סוף ההקמה ואחרי הפעלה מחדש.
   אפשר להוסיף עד שלוש רשתות שהטאבלט יעבור ביניהן (`wifi.networks` בקובץ המדיניות, או `--wifi-network`); הסיסמאות נקראות ממשתנה סביבה (`passwordEnv`) או נשאלות בהקלדה (`passwordPrompt`), ואף פעם לא נכתבות בקובץ.

אחרי הסריקה מחברים את הטאבלט פעם אחת למחשב ב־USB ומריצים:

```powershell
py tools\dg.py -s SERIAL set-pin
py tools\dg.py apply docs\examples\school-class-policy.json
```

- החליפו את `SERIAL` במספר הסידורי שמופיע ליד הטאבלט בפלט של `adb devices`.
  הפקודה `set-pin` קובעת את ה־PIN מהכספת של Windows ושומרת בה גם את קוד השחזור.
- `apply` מאשר את חשבונות ה־FRP שהגיעו בקוד ה־QR.

## 4. מכאן והלאה: פקודה אחת

| מה רוצים | פקודה |
| --- | --- |
| לראות מה מצב הטאבלט | `py tools\dg.py status` |
| לשמור את כל המדיניות לקובץ | `py tools\dg.py get --out class.json` |
| להחיל קובץ ששיניתם | `py tools\dg.py apply class.json` |
| להוסיף אתר | `py tools\dg.py add-site "ספרייה" https://library.example.org` |
| להסיר אתר | `py tools\dg.py remove-site "ספרייה"` |
| לנעול או לשחרר את הקיוסק | `py tools\dg.py lock` / `py tools\dg.py unlock` |

כמה טאבלטים מחוברים? מוסיפים `-s <מספר סידורי>`. את המספרים מציג `adb devices`.

## 5. או פשוט מבקשים מ־Claude

ב־Claude Code, בתיקיית הפרויקט:

- "הוסף את האתר של הספרייה לכל הטאבלטים המחוברים."
- "מה מצב הסינון בטאבלט של הכיתה?"
- "נעל מחדש את הקיוסק בכל הטאבלטים."

Claude מריץ את אותן פקודות `dg.py`, ומראה מה ישתנה לפני שהוא מחיל.

## 6. מה לא משתנה בלי המחשב

- ה־PIN וקוד השחזור נשארים רק אצלכם, בכספת המחשב. הם אף פעם לא נכנסים לקובץ, לקוד QR או לשרת.
- ניהול מרחוק (בלי USB) עובר רק דרך מדיניות שנחתמת במחשב שלכם (`fleet_admin.py`). השרת רק מעביר אותה הלאה.
- ה־MCP של Claude יכול להציג מצב, כולל מצב הסינון, אבל לא יכול לשנות מדיניות.

## 7. שינוי מרחוק, בלי כבל

אותו קובץ מדיניות, פקודה אחת:

```powershell
py tools\dg.py fleet push class.json
py tools\dg.py fleet status
```

- `fleet push` משווה למדיניות האחרונה שהשרת מחזיק ושואל לפני החתימה. אם השרת מחזיר גרסה וטביעת אצבע של הקובץ בלי תוכן המדיניות, מספקים קובץ חתום תואם עם `--previous FILE`. הסקירה דורשת תוכן או טביעת אצבע מהשרת.
- שינוי בקיוסק דורש `--allow-kiosk`, ושינוי בסינון או בסינון הביתי דורש `--allow-network`. האישורים נשמרים בהערה החתומה. `--yes` מדלג רק על שאלת האישור הכללית.
- החתימה נעשית במחשב שלכם לגרסה אחת מעל הגרסה שנבדקה. לפני ההעלאה נבדק שהמדיניות ורשימת הטאבלטים בחתימה תואמות למה שהוצג בסקירה. השרת מעביר את המדיניות החתומה לטאבלטים בסנכרון הבא.
- אחרי תקלה זמנית בהעלאה, `py tools\dg.py fleet upload <envelope>` שולח שוב בדיוק את הקובץ שנשמר אחרי הסקירה, עם אותו קובץ מצב ואותו שרת. אם הקובץ חסר או השתנה, הניסיון החוזר נדחה. אם השרת כבר התקדם לגרסה חדשה, מריצים שוב `fleet push` כדי לסקור את המדיניות העדכנית.
- חלקים שמדיניות מרחוק לא יכולה לשאת (למשל חלון העדכונים) מופיעים ברשימה ונשארים בחוץ. אותם משנים בכבל, עם `dg.py apply`.
- אסימון הניהול הוא אסימון לצי אחד (`fleet-upload`), שמונפק פעם אחת במחשב השרת:
  `python -m device_guard_server issue-credential --db <state.sqlite> --fleet-id <fleet> --scope fleet-upload --label owner-pc-fleet-upload`.
  שומרים אותו בכספת המחשב עם `py tools\dg.py fleet set-token`. אסימון־העל של השרת (לכל הציים) נדחה, אלא אם מוסיפים `--bootstrap` במפורש.
- סיסמת מפתח החתימה מוקלדת בחלון הפקודות, לתוך המשתנה שכתוב ב־`fleet.json`. לא האסימון ולא הסיסמה נכתבים לקובץ.
- טאבלט שהשרת לא מכיר נדחה: קודם רושמים אותו, ו־`py tools\dg.py fleet status` מראה אילו טאבלטים רשומים.
- כל טאבלט צריך רשומת הרשמה מאומתת. בלעדיה החתימה נדחית. רק עם `--allow-untrusted` מפורש היא אפשרית: מופיעה אזהרה, מקלידים את מספר הטאבלטים הלא מאומתים (גם `--yes` לא מדלג על זה), והשימוש נרשם בקובץ המצב.
- `fleet status` מראה איזו גרסה הטאבלט אימת (`verifiedGeneration`) ומה מצב הסינון (`filterStatus`).
- את הפרטים (`fleet.json` ומה הוא מכיל) מפרט [המדריך באנגלית](../tools/README.md#the-remote-path-in-one-command-dgpy-fleet).

</div>
