<!-- logo -->
<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="about/logo-dark.svg">
    <img src="about/logo.svg" height="84" alt="M365-Defender-Kuwait-Hunting">
  </picture>
</p>
<!-- /logo -->

# M365-Defender-Kuwait-Hunting

Fraud aimed at Kuwait knows Kuwait. It writes in the name of a ministry or a bank, it uses Ramadan and the national days, and it mixes Arabic with English. These fifty queries look for it in Microsoft Defender XDR and Microsoft Sentinel. Some of them look for the Civil ID, the IBAN and the phone number where they should not be, and others for sign-ins at hours and from places that do not fit a workplace in Kuwait.

The general set, for ATMs, roles and shared files, is in [M365-Defender-Hunting](https://github.com/SiteQ8/M365-Defender-Hunting).

## Before the first run

**Most of these queries stop with an error as they are written.** The comment above each one says what to change, and with that change every query passes Microsoft's KQL parser. The same few points come back again and again:

| What to change | Why |
|---|---|
| Write `Subject` for `Body`, in 37 queries | Advanced hunting keeps the subject of a message and never its text. `EmailEvents` has no column named `Body` |
| Start a new `\| extend` where the comment says | A column cannot be used in the same `extend` that makes it |
| Put round brackets around the pattern in `extract_all` | It returns only what is inside a group |
| `SA`, `AE` and `CN` for Saudi Arabia, the Emirates and China | The sign-in log writes a country as two letters |
| Your own names for those that end in `.example` | The banks, phone companies and apps in the lists are invented |
| The address ranges of your own providers | Those in the file are examples. The real ones are in the RIPE database |
| The holidays and the months of Ramadan | They are those of 2025, and some are wrong |

To search the text of a message or a file, use a policy in Microsoft Purview. It reads the text, and the patterns for the Civil ID and the IBAN serve there too.

## Run one

Each file holds several queries with an empty line between them. Paste the whole file into Advanced hunting in the [Defender portal](https://security.microsoft.com), put the cursor in one query and run it. In Microsoft Sentinel the place is called Logs.

The queries on mail need Defender for Office 365, those on files and working hours need Defender for Cloud Apps, and those on sign-ins need the Entra log in a Microsoft Sentinel workspace. The pack for the Civil ID also reads Defender for Endpoint. Security Reader is enough to run them, with Microsoft Sentinel Reader for the sign-ins. They read and change nothing.

## The queries

### [The language of the message](Arabic-Language-Analysis.kql)

Reads mail.

| Query | What it finds |
|---|---|
| Arabic mail that presses the reader | Arabic mail that hurries the reader, asks for a click and carries several links, or speaks for a bank or a ministry without coming from one. |
| An Arabic greeting, an English instruction | The two languages mixed the way fraud mixes them: a greeting in Arabic and a click in English, a religious phrase next to a prize, or Arabic in Latin letters such as inshallah. |
| Letters that imitate others | A character that turns the direction of the text, too many diacritics, or Arabic and Latin letters that look alike. |
| Arabic words in the name of a site | A link whose domain mixes Arabic and Latin letters, or has the Arabic word for bank, Kuwait or government outside the country. |
| Kuwaiti dialect from outside Kuwait | Kuwaiti words (شلونك and وايد) or customs such as the diwaniya and the gergaian, in a message that does not come from a .kw address. |
| Hidden marks that turn the text | The invisible characters that set the direction of the text, next to banking words, links or a call to click. They can hide the true end of a name. |

### [Banks, the market and the dinar](Kuwait-Banking-Threats.kql)

Reads mail.

| Query | What it finds |
|---|---|
| Links that borrow the name of a bank | Delivered mail with a link to a bank on your list, or to any .kw name with the word bank in it, that also hurries the reader or comes from another domain. |
| Tips and threats about shares | A message about trading that promises a sure return, warns of a margin call or sets a deadline. |
| Offers on the dinar | An amount in dinars or another currency with a special rate, the black market, cash only or bitcoin. |
| Property offers | An offer in one of sixteen areas of Kuwait with a sure return, a deadline, cash only, or several links from abroad. The signs are added up in one score. |
| Islamic finance | A message about murabaha, sukuk or takaful that promises a sure halal profit, claims a fatwa or contradicts itself. |
| In the name of the Central Bank | A sender or a subject that speaks for the Central Bank of Kuwait without coming from cbk.gov.kw, with a link, an attachment or a request to sign in. |
| The end of the quarter | Mail to finance and audit staff about an urgent payment, audit findings or a budget, in the last month of a quarter. |

### [Holidays, charity and customs](Kuwait-Cultural-Attacks.kql)

Reads mail.

| Query | What it finds |
|---|---|
| Ramadan, Eid and Hajj | Mail from outside .kw that uses a holiday and carries several links, an attachment, a deadline, a charity or a prize. |
| Zakat and charity | An appeal for zakat, orphans or a mosque with a deadline, cash only, bitcoin, or more than five links. |
| The national days | A patriotic theme with a prize, a benefit, a discount or a survey, or a sender who speaks for the government from an outside address. |
| Pressure in the name of religion | Arabic mail that promises a reward from God, speaks of duty or sin, and hurries the reader. |
| Campaigns by season | How many such messages each sender sent in each season, and to how many people. |
| Family honour and falling behind | Mail that plays on the honour of the family, on losing a tradition or on being late to a technology. |

### [Place and time](Kuwait-Geolocation-Anomalies.kql)

Reads the sign-in log, and the activity in SharePoint, OneDrive and Exchange.

| Query | What it finds |
|---|---|
| Sign-ins from outside | Successful sign-ins by country and address range, with those from abroad at the top. |
| Outside working hours | Downloads, mail reading, sending and changes to files at night, or on Friday and Saturday. |
| From one country to another | The same person in two countries within twelve hours, and how likely the journey is. |
| VPN and proxies | Sign-ins whose country and address range do not agree, and those from a place you have named as a VPN. |
| Changes of provider | People who sign in from more than two providers in a week, or from a business line at night. |
| From the Gulf and beyond | Thirty days of sign-ins from other countries, by region, with administrators marked. |
| On public holidays | Downloads, sending and changes to files on a public holiday, or at the weekend outside working hours. |

### [Ministries and public bodies](Kuwait-Government-Targeting.kql)

Reads mail.

| Query | What it finds |
|---|---|
| Links that borrow a government name | Delivered mail with a link that looks like a government site and is not one. |
| Ministry of Interior | A residence permit, a visa, a fine or a deportation, from a sender outside gov.kw who uses the name of the ministry and hurries the reader. |
| Civil ID and certificates | Mail about the Civil ID or a certificate that does not come from paci.gov.kw. A request to update or verify scores higher. |
| Customs | A parcel that is held or a duty to pay, from a sender outside gov.kw who speaks for Customs. |
| The Municipality | Building permits, trade licences and fines from a sender outside gov.kw. |
| Work permits | Work permits, transfers of sponsorship and threats of a work ban from a sender outside gov.kw. |
| Government services online | The government portal, the mobile ID or an electronic signature, from any address but e.gov.kw, with a request to sign in or verify. |
| All of them, by sender | Seven days of such messages counted for each sender and public body, with the tactics they used. |

### [Personal data](Kuwait-PII-Detection-Queries.kql)

Reads mail, and the activity in SharePoint, OneDrive and Exchange.

| Query | What it finds |
|---|---|
| Civil ID in mail | Twelve digits with a valid birth date inside, in a message that mentions an ID. |
| Civil ID in the name of a file | The same digits in the record of a download, an upload or a change in SharePoint and OneDrive. It sees the name and the path of the file, not what is inside it. |
| Passport numbers | One or two letters and seven or eight digits, in a message that mentions a passport or a journey. Other reference numbers have the same shape. |
| Phone numbers | Eight digits that begin with 2, 5, 6 or 9, with or without 965. |
| IBAN | A Kuwaiti IBAN: KW, two digits, and twenty six letters and digits, four of which name the bank. |
| Salary certificates and permits | A salary certificate, a work permit or a residence permit, with an attachment or from abroad. |
| All of them in one message | A count of each kind of number in every message, with a score in which the Civil ID weighs most. |
| Old personal data | Meant to list files with personal data that are older than six months. |

### [Phone and internet](Kuwait-Telecom-Impersonation.kql)

Reads mail.

| Query | What it finds |
|---|---|
| A provider that is not one | A bill, a renewal or a prize under the name of a provider, from a domain that is not theirs. |
| SIM swap and number change | Mail about a SIM swap, a change of number or a code that opens a locked phone, with the Kuwaiti mobile numbers in it. |
| Routers and DNS | An offer of more speed, a new router or a change of DNS settings. The last one can send every device in a house to the attacker. |
| Messaging and local apps | WhatsApp, Instagram, Snapchat or a local app in the subject, with a suspended account, a verification or a prize. |
| The ministry and the regulator | Licences, spectrum and fines in the name of the Ministry of Communications or CITRA, from another address. |
| Cables, towers and data centres | Mail about an attack, an outage or maintenance at a named site in Kuwait. |
| All of them, by sender | Seven days of telecom messages counted for each sender, leaving out the domains of the providers. |

### [The Civil ID everywhere](PACI-test.kql)

One long query that looks for the number in subject lines, attachment names, links, cloud activity, command lines, file names and addresses. It is the only one here that works out the check digit.

## How a Civil ID is built

| Digits | Meaning |
|---|---|
| 1 | The century: 2 for the years from 1900, 3 for the years from 2000 |
| 2 to 7 | The birth date: two digits each for the year, the month and the day |
| 8 to 11 | A serial number |
| 12 | A check digit, worked out from the other eleven |

The century, the date and the last digit all have to fit, and among random numbers of twelve digits about one in fifteen hundred does. A match that fits deserves a look.

## Before you act on a match

- Honest messages use these words too. A bank does write about murabaha, and a colleague does say شلونك. Look at the sender first.
- The number is masked in the answer and the subject line beside it is not. Take `Subject` out of the last `project` when others will see the result.
- These queries were read by a parser, not run on a live tenant. Try them on a day whose mail you know.

<!-- about -->
## The author and the book

<a href="https://cyberingulf.3li.info/"><img src="about/books-en.webp" width="360" align="right" alt="The two books standing side by side, the English textbook in front and the Arabic reference behind it"></a>

M365-Defender-Kuwait-Hunting is by [Ali AlEnezi](https://3li.info), a senior security architect in Kuwait who leads security architecture at one of the largest financial institutions in the country and chairs cybersecurity risk committees in the financial sector in Kuwait and the Arabian Gulf.

Its information is used to update his textbook, [Cybersecurity in the Gulf](https://cyberingulf.3li.info/). Ramadan and the holidays move every year and fraud finds new words, so the lists are updated here first and the examples in the book are taken from them. It adds:

- How a Civil ID is built, and how its date and its last digit set it apart from most other numbers of twelve digits (chapter 10, Data Protection and Privacy Engineering)
- Working hours, the Friday and Saturday weekend and the holidays as the baseline for an alert on a sign-in (chapter 19, Security Operations, Threat Intelligence and Incident Response)
- The Arabic wording of fraud as it arrives in messages, from urgency to zakat to the renewal of a residence permit (chapter 21, People, Culture and Workforce)

<br clear="both">

<div dir="rtl">

## عن الأداة والكتاب

<a href="https://gulfcyber.3li.info/"><img src="about/books-ar.webp" width="360" align="left" alt="الكتابان واقفان جنبا إلى جنب، المرجع العربي في الأمام والكتاب الإنجليزي خلفه"></a>

خمسون استعلاما بلغة KQL تبحث في سجلات Microsoft Defender وMicrosoft Sentinel عن الاحتيال الموجه إلى الكويت، من رسالة باسم وزارة أو بنك إلى رقم مدني ظهر في غير مكانه.

أعدها [علي العنزي](https://3li.info)، وهو مهندس وقيادي في أمن المعلومات يقود هندسة الأمن في إحدى كبرى المؤسسات المالية في الكويت، ويرأس لجانا لمخاطر الأمن السيبراني في القطاع المالي في الكويت والخليج العربي.

تستخدم معلومات الأداة في تحديث كتابه [«المرجع الخليجي الشامل في الأمن السيبراني»](https://gulfcyber.3li.info/).

تتغير مواعيد رمضان والأعياد كل عام وتظهر ألفاظ جديدة في رسائل الاحتيال، فتحدث القوائم هنا أولا ثم تؤخذ منها أمثلة الكتاب.

- تركيب الرقم المدني وخانة التحقق فيه، وهما ما يميزه عن أغلب الأرقام المكونة من 12 خانة (الفصل 11، أمن البيانات والخصوصية)
- دوام العمل وعطلة الجمعة والسبت والأعياد حين تصبح قاعدة لإنذار عن دخول في غير وقته (الفصل 14، مراقبة الأمن والعمليات الأمنية)
- ألفاظ الاحتيال بالعربية كما ترد في الرسائل، من الاستعجال إلى الزكاة إلى تجديد الإقامة (الفصل 17، العنصر البشري والتوعية الأمنية)

<br clear="both">

</div>
<!-- /about -->

## License

MIT, see [LICENSE](LICENSE).
