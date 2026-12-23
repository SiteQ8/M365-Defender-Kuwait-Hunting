# <img src="about/mark.svg" width="36" height="36" alt="" align="center"> M365-Defender-Kuwait-Hunting

<!-- film -->
![Ten seconds of the query on the Ministry of Interior: it reads ten invented messages line by line and three are left](about/flow.gif)

Ready queries for fraud aimed at Kuwait, from fake bank messages to exposed Civil IDs.

**[How it works](https://github.3li.info/m365-defender-kuwait-hunting/)** | [بالعربية](#بالعربية)
<!-- /film -->

Fraud aimed at Kuwait knows Kuwait. It writes in the name of a ministry or a bank, it uses Ramadan and the national days, and it mixes Arabic with English. These fifty queries look for it in Microsoft Defender XDR and Microsoft Sentinel. Some of them look for the Civil ID, the IBAN and the phone number where they should not be, and others for sign-ins at hours and from places that do not fit a workplace in Kuwait.

The general set, for ATMs, roles and shared files, is in [M365-Defender-Hunting](https://github.com/SiteQ8/M365-Defender-Hunting).

## Before the first run

The lists in these queries are examples. Put your own facts in them before you trust an answer:

| What to change | Why |
|---|---|
| The names that end in `.example` | The banks, phone companies and apps in the lists are invented |
| The working hours and the country | They are 8 to 17 from Sunday to Thursday in Kuwait, `KW` in the logs |
| The number of your office network | `64500` is a number kept for examples. Yours is in the RIPE database |
| The holidays and the seasons | They are those of 2027. The days that follow the moon are the expected ones: correct them when they are announced |

Every query was read with Microsoft's KQL parser, and every column was compared with Microsoft's documentation in December 2026. They look for words in the subject of a message, because advanced hunting never keeps its text. In the Arabic patterns `[اأإ]` and `[ةهت]` stand for letters that people write in more than one way.

To search the text of a message or a file, use a policy in Microsoft Purview. It reads the text, and the patterns for the Civil ID and the IBAN serve there too.

## Run one

Each file holds several queries with an empty line between them. Paste the whole file into Advanced hunting in the [Defender portal](https://security.microsoft.com), put the cursor in one query and run it. In Microsoft Sentinel the place is called Logs.

The queries on mail need Defender for Office 365 Plan 2. Those on files and working hours need Defender for Cloud Apps with Microsoft 365 connected to it. Those on sign-ins need the Entra log in a Microsoft Sentinel workspace, which takes Entra ID P1 or P2, and the parts that look at risk take P2. The pack for the Civil ID also reads Defender for Endpoint Plan 2.

Security Reader is enough to run them, with Microsoft Sentinel Reader for the sign-ins. They read and change nothing.

## The queries

### [The language of the message](Arabic-Language-Analysis.kql)

Reads mail.

| Query | What it finds |
|---|---|
| Arabic mail that presses the reader | Arabic mail from outside with two signs or more: it hurries the reader, asks for a click or a sign-in, carries several links, or speaks for a bank or a ministry without coming from one. |
| An Arabic greeting, an English instruction | The two languages mixed the way fraud mixes them: a greeting or the name of an authority in Arabic and a click in English, a religious phrase next to a prize, or Arabic in Latin letters such as inshallah. |
| Letters that imitate others | A mark that turns the direction of the text, more than ten short vowels, an Arabic letter in the middle of a Latin word, or a Cyrillic or Greek letter in a Latin word, where it looks the same. |
| Arabic words in the name of a site | A link whose name mixes Arabic and Latin letters in one word, or has the Arabic word for bank, Kuwait or government and does not end in .kw. |
| Kuwaiti dialect from outside Kuwait | Kuwaiti words (شلونك and وايد) or customs such as the diwaniya and the gergaian, in a message from outside that does not come from a .kw address. |
| Hidden marks that turn the text | The invisible characters that set the direction of the text, in the name of an attachment, or in a subject next to banking words, links or a call to click. They can hide the true end of a name: a program can look like a document. |

### [Banks, the market and the dinar](Kuwait-Banking-Threats.kql)

Reads mail.

| Query | What it finds |
|---|---|
| Links that borrow the name of a bank | Delivered mail from outside with a link to a site that has the name of a bank on your list in it, or the words bank and Kuwait, and that is not on the list of its real domains. |
| Tips and threats about shares | A message from outside about trading that promises a sure return, warns of a margin call or sets a deadline. |
| Offers on the dinar | An amount in dinars or another currency with a special rate, the black market, cash only or bitcoin, from outside. |
| Property offers | An offer in one of sixteen areas of Kuwait with a sure return, a deadline, cash only, or several links from abroad. The signs are added up in one score. |
| Islamic finance | A message from outside about murabaha, sukuk or takaful that promises a sure halal profit, claims a fatwa or contradicts itself. |
| In the name of the Central Bank | A sender or a subject that speaks for the Central Bank of Kuwait without coming from cbk.gov.kw, with a link, an attachment or a request to sign in. |
| The end of the quarter | Mail from outside to finance and audit staff about an urgent payment, audit findings, a budget or the closing of the year, in the last month of a quarter. March also closes the financial year of the state. |

### [Holidays, charity and customs](Kuwait-Cultural-Attacks.kql)

Reads mail.

| Query | What it finds |
|---|---|
| Ramadan, Eid and Hajj | Mail from outside .kw that uses a holiday and carries several links, an attachment, a deadline, a charity or a prize. |
| Zakat and charity | An appeal from outside for zakat, orphans or a mosque with a deadline, cash only, bitcoin, or more than five links. |
| The national days | A patriotic theme with a prize, a benefit, a discount or a survey, or a sender who speaks for the government from an outside address. |
| Pressure in the name of religion | Arabic mail from outside that promises a reward from God or speaks of duty or sin, and hurries the reader. |
| Campaigns by season | How many messages about the season each outside sender sent in it, and to how many people. |
| Family honour and falling behind | Mail from outside that plays on the honour of the family, on losing a tradition or on being late to a technology. |

### [Place and time](Kuwait-Geolocation-Anomalies.kql)

Reads the sign-in log, and the activity in SharePoint, OneDrive and Exchange.

| Query | What it finds |
|---|---|
| Sign-ins from outside | Successful sign-ins from outside Kuwait in the last day, by person, country and network, those outside working hours first. |
| Outside working hours | How many files each person downloaded or changed and how many messages they sent at night, or on Friday and Saturday, and whether they read mail from outside Kuwait then. |
| From one country to another | The same person in two countries within twelve hours, with the distance and whether a plane could make it. |
| VPN and proxies | Sign-ins and activity from an address that hides where it comes from, and sign-ins from a place that you have named as a VPN. |
| Changes of provider | People who sign in inside Kuwait from more than two networks in a week, or from your own office line at night. |
| From the Gulf and beyond | Thirty days of sign-ins from other countries, by person and region, with administrators marked by their name. |
| On public holidays | Downloads, sending and changes to files on a public holiday in Kuwait, or on Friday and Saturday before 8 and after 17. |

### [Ministries and public bodies](Kuwait-Government-Targeting.kql)

Reads mail.

| Query | What it finds |
|---|---|
| Links that borrow a government name | Delivered mail with a link that looks like a government site and is not one: its name has gov, or the short name of a public body or of a government app, next to kw or kuwait, and does not end in .gov.kw. |
| Ministry of Interior | A residence permit, a visa, a fine or a deportation, from a sender outside gov.kw who uses the name of the ministry and hurries the reader, or adds a link or an attachment. |
| Civil ID and certificates | Mail from outside about the Civil ID or a certificate that does not come from gov.kw. A sender who takes the name of the authority, or a request to update or verify, scores higher. |
| Customs | A parcel that is held or a duty to pay, from a sender outside gov.kw who speaks for Customs. |
| The Municipality | Building permits, health certificates, closures and fines in the name of the Municipality from a sender outside gov.kw. |
| Work permits | Work permits, transfers of residence and threats of a work ban from a sender outside gov.kw. |
| Government services online | The government portal, the Sahel app, the mobile ID or an electronic signature, from a sender outside gov.kw, with a request to sign in or verify. |
| All of them, by sender | Seven days of messages in the name of a public body counted for each sender outside gov.kw and each body, with the tactics they used. |

### [Personal data](Kuwait-PII-Detection-Queries.kql)

Reads mail, and the activity in SharePoint, OneDrive and Exchange.

| Query | What it finds |
|---|---|
| Civil ID in mail | Twelve digits with a valid birth date inside, in the subject of a message that mentions an ID. |
| Civil ID in the name of a file | The same digits in the name or the path of a file that someone downloaded, uploaded, opened or changed in SharePoint and OneDrive. It does not see what is inside the file. |
| Passport numbers | One or two letters and seven or eight digits, in the subject of a message that mentions a passport or a journey. Other reference numbers have the same shape. |
| Phone numbers | Eight digits that begin with 2, 5, 6, 9 or 41, with or without 965, in the subject of a message. |
| IBAN | A Kuwaiti IBAN in the subject of a message: KW, two digits, four letters that name the bank, and twenty-two letters and digits. |
| Salary certificates and permits | A subject about a salary certificate, a work permit or a residence permit, with an attachment or from outside .kw. |
| All of them in one message | A count of each kind of number in every subject, with a score in which the Civil ID weighs most. |
| Old personal data | Files whose name speaks of a Civil ID, a passport, a salary or a bank account and that nobody used for two weeks or more, the longest first. |

### [Phone and internet](Kuwait-Telecom-Impersonation.kql)

Reads mail.

| Query | What it finds |
|---|---|
| A provider that is not one | A bill, a renewal, a prize or a request to verify under the name of a provider, from a domain that is not theirs. |
| SIM swap and number change | Mail about a new SIM, a change of number or a code that opens a locked phone, with the number of Kuwaiti mobile numbers in the subject. |
| Routers and DNS | An offer from outside of more speed, a new router or a change of DNS settings. The last one can send every device in a house to the attacker. |
| Messaging and local apps | WhatsApp, Instagram, Snapchat or a local app in the subject, with a suspended account, a verification or a prize, from an address that is not theirs. |
| The ministry and the regulator | Licences, spectrum and fines in the name of the Ministry of Communications or CITRA, from an address outside gov.kw. |
| Cables, towers and data centres | Mail about an attack, an outage or maintenance on a cable, a tower or a data centre at a named place in Kuwait. |
| All of them, by sender | Seven days of messages from outside about phone and internet counted for each sender, leaving out the domains of the providers and of the government. |

### [The Civil ID everywhere](PACI-test.kql)

One long query that looks for the number in subject lines, attachment names, links, the names of files in SharePoint and OneDrive, command lines, file names and addresses. It is the only one here that works out the check digit.

## How a Civil ID is built

| Digits | Meaning |
|---|---|
| 1 | The century: 2 for the years from 1900, 3 for the years from 2000 |
| 2 to 7 | The birth date: two digits each for the year, the month and the day |
| 8 to 11 | A serial number |
| 12 | A check digit, worked out from the other eleven: multiply them by 2, 1, 6, 3, 7, 9, 10, 5, 8, 4 and 2, add up, and take the remainder of the sum by eleven away from eleven |

The rule for the last digit is the one in [django-localflavor](https://django-localflavor.readthedocs.io/en/1.2/_modules/localflavor/kw/forms/), a public library that checks national numbers. The century, the date and the last digit all have to fit, and among random numbers of twelve digits about one in sixteen hundred does. A match that fits deserves a look.

## Before you act on a match

- Honest messages use these words too. A bank does write about murabaha, and a colleague does say شلونك. Look at the sender first.
- The number is masked in the answer and the subject line beside it is not. Take `Subject` out of the last `project` when others will see the result.
- These queries were read by a parser, not run on a live tenant. Try them on a day whose mail you know.

<!-- about -->
## In my textbook

<a href="https://cyberingulf.3li.info/"><img src="about/books-en.webp" width="280" align="right" alt="The two books standing side by side, the English textbook in front and the Arabic reference behind it"></a>

The wording of fraud in these queries goes into the chapter on people and culture of my textbook, [Cybersecurity in the Gulf](https://cyberingulf.3li.info/). How a Civil ID is built, and its check digit, goes into the one on data protection.

M365-Defender-Kuwait-Hunting is the work of [Ali AlEnezi](https://3li.info), a senior security architect in Kuwait. [My other tools](https://github.3li.info/)

<br clear="both">

<div dir="rtl">

## بالعربية

<!-- film-ar -->
استعلامات جاهزة تكشف الاحتيال الموجه إلى الكويت، من رسائل البنوك المزيفة إلى تسرب الرقم المدني.

**[شرحها](https://github.3li.info/m365-defender-kuwait-hunting/ar/)**
<!-- /film-ar -->

<a href="https://gulfcyber.3li.info/"><img src="about/books-ar.webp" width="280" align="left" alt="الكتابان واقفان جنبا إلى جنب، المرجع العربي في الأمام والكتاب الإنجليزي خلفه"></a>

ألفاظ الاحتيال في هذه الاستعلامات مادة لفصل العنصر البشري والتوعية الأمنية في كتابي [«المرجع الخليجي الشامل في الأمن السيبراني»](https://gulfcyber.3li.info/)، أما تركيب الرقم المدني وخانة تحققه ففي فصل أمن البيانات والخصوصية.

&rlm;M365-Defender-Kuwait-Hunting من عمل [علي العنزي](https://3li.info)، وهو مهندس وقيادي في أمن المعلومات في الكويت، و[هذه بقية أدواتي](https://github.3li.info/ar/).

<br clear="both">

</div>
<!-- /about -->

## License

MIT, see [LICENSE](LICENSE).
