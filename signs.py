"""Warning signs an ordinary person can notice, with plain meanings and steps.
Descriptions are matched by word patterns (English, Nepali, Hindi, Finnish); the person confirms the match."""
import re
import unicodedata

STEPS = {
    "nocode": ("Do now", "Don't share the code with anyone, and don't approve a sign-in you didn't start.", "Real support staff never ask for a code. If someone calls or writes asking for it, stop talking to them."),
    "bank": ("Do now", "Call your bank, using the number printed on your card.", "Ask them to block the card or account and dispute the payments."),
    "offline": ("Do now", "Disconnect the computer from the internet, but leave it switched on.", "Turn off Wi-Fi or unplug the network cable. Switching the computer off can erase useful traces."),
    "shot": ("Preserve", "Take a screenshot or photo of what you saw, including the time.", "Do this before you close or delete any message."),
    "nopay": ("Preserve", "Don't pay, and don't delete the locked files.", "Paying doesn't guarantee you get the files back. Some locked files can be recovered later."),
    "password": ("Contain", "Change the password of the affected account, using a device you trust.", "Open the official website or app yourself, not through a link in a message. Choose a password you use nowhere else, and change it anywhere else you used the old one."),
    "sessions": ("Contain", "Sign out of all devices in the account's security settings.", "Look for 'Your devices' or 'Where you're signed in'. Remove anything you don't recognise."),
    "recovery": ("Contain", "Check that the recovery email, phone number and mail forwarding are still yours.", "Attackers change these so they can get back in."),
    "getback": ("Contain", "Use the service's official account recovery page.", "Go to the service's own website and choose 'Forgot password' or 'Account recovery'. Don't pay anyone who offers to recover it."),
    "warn": ("Contain", "Tell your contacts not to open recent messages from you.", "Use a phone call or another account."),
    "remove": ("Remove", "Remove remote-control apps and programs you didn't install.", "In Windows: Settings, Apps, Installed apps. AnyDesk and TeamViewer are common ones."),
    "scan": ("Remove", "Run a full virus scan.", "In Windows: open Windows Security, Virus & threat protection, Scan options, Full scan."),
    "twostep": ("Recover", "Turn on two-step verification.", "An authenticator app or passkey is safer than text messages."),
    "police": ("Recover", "Report it to the police or your country's cybercrime service.", "Bring your screenshots and the times."),
    "help": ("Settle open questions", "If this is a work device, tell your IT team. They can add computer records as a new case.", "With records, HACKSMITH can check whether what you saw was really an attack.")}

# id: technique, title, what it can mean, innocent explanation, steps, pattern
SIGNS = {
    "login": ("T1078", "A login you don't recognise", "Someone else may have signed in to your account.", "It could be your own new device, an app, or a location shown wrongly.",
              ["shot", "password", "sessions", "recovery", "twostep"],
              r"(new|unknown|strange|unusual|unrecogni[sz]ed|suspicious|another|someone).{0,25}(log-?\s?in|logged|sign(ed)?[ -]?in|device)|(log-?\s?in|sign-?\s?in).{0,30}(don.?t|not |wasn.?t|didn.?t|never|unknown|aayo|bhayo|hua)|लगइन|लग इन|लॉगिन|लॉग इन|साइन इन|kirjautumi|kirjautunut|kirjauduttu"),
    "code": ("T1621", "A verification code you didn't ask for", "Someone may be trying to sign in as you, and may already know your password.", "Someone may have typed their own phone number or email wrongly.",
             ["nocode", "password", "sessions", "twostep"],
             r"verif\w* (code|number|message|sms)|one[- ]time|\botp\b|\b2fa\b|(security|log-?in|sign-?in|text|sms|digit).{0,10}code|code.{0,20}(appear|came|sent|receiv|popp|aayo|aaya|ayo)|(got|received|saw).{0,15}code|कोड|ओटीपी|vahvistusko|koodi"),
    "shared": ("T1598", "You gave someone a password or code", "They can use it to get into your account.", "The person may have been genuine, but it's safest to change it anyway.",
               ["password", "sessions", "recovery", "twostep"],
               r"\bi (gave|told|shared|sent|typed|entered).{0,30}(password|code|otp|\bpin\b|card)|(पासवर्ड|कोड|ओटीपी).{0,20}(दिएँ|दिएं|भनेँ|पठाएँ|दे दिया|बता दिया|भेज दिया)|(annoin|kerroin|syötin).{0,30}(salasana|koodi|tunnu)"),
    "locked": ("T1531", "You can't get into your account", "Someone may have changed your password to keep you out.", "You may have forgotten the password, or the service may be down.",
               ["getback", "recovery", "warn", "twostep"],
               r"(can.?t|cannot|can not|unable to|won.?t let me).{0,15}(log|sign|get in|access)|locked out|password.{0,20}(changed|not work|doesn.?t work)|खाता.{0,15}(खुल्दैन|खुलेन|लक|बन्द|बंद|लॉक|नहीं खुल)|en pääse|lukittu|lukkiutu"),
    "link": ("T1566", "You opened a suspicious link or file", "The page may have stolen your details, or the file may have installed something.", "The message may have been genuine.",
             ["shot", "password", "scan", "twostep"],
             r"click|opened.{0,20}(link|attachment|file|mail)|phishing|(suspicious|strange|fake) (link|e?-?mail|message|website)|लिङ्क|लिंक|linkki|linki[ns]|klikka|liittee?n?\b"),
    "money": ("T1657", "Money or purchases you didn't make", "Someone may be using your card or bank account.", "It could be a subscription, or someone in your family.",
              ["bank", "shot", "password", "police"],
              r"money|purchase|payment|\bbank|charged|transaction|\bpaisa|पैसा|पैसे|बैंक|बैङ्क|रकम|\braha|pankki|veloit|ostok"),
    "ransom": ("T1486", "Files won't open, or a message asks for money", "Your files may have been locked by ransomware.", "A single damaged file, or a missing program, can look similar.",
               ["offline", "nopay", "shot", "police", "help"],
               r"ransom|encrypted|files?.{0,20}(won.?t|can.?t|don.?t|not).{0,10}open|bitcoin|फिरौती|फाइल.{0,15}(खुल्दैन|खुलेन|नहीं खुल)|lunnas|tiedosto.{0,25}(aukea|avaudu)"),
    "popup": ("T1204", "Strange pop-ups or programs", "An unwanted or harmful program may be running.", "Many pop-ups are only adverts from a website.",
              ["shot", "remove", "scan"],
              r"pop[- ]?up|virus|malware|(strange|unknown|weird) (program|app|window)|भाइरस|वायरस|पप ?अप|पॉप ?अप|ponnahdus|haittaohjel|outo ohjelma"),
    "sent": ("T1586", "Messages sent that you didn't write", "Someone may be using your account to trick other people.", "The sender's name can be faked without anyone entering your account.",
             ["password", "sessions", "recovery", "warn", "twostep"],
             r"(messages?|e?-?mails?|posts?).{0,30}\bi (didn.?t|never|did not)|(friends?|contacts?).{0,10}(got|received|say)|from my account|(सन्देश|मेसेज|म्यासेज|संदेश|मैसेज).{0,30}(पठाएको छैन|पठाइन|नहीं भेज)|viestej.{0,40}(en ole|en lähet)"),
    "remote": ("T1219", "Someone controlled your computer", "A person may have remote access to it.", "A faulty mouse or touchpad can move the pointer too.",
               ["offline", "remove", "password", "scan", "help"],
               r"(mouse|cursor|pointer).{0,20}(mov|itself|own)|remote(ly)? (control|access)|anydesk|teamviewer|took over|माउस|\bhiiri|etäyhte|etäohja"),
    "other": ("T0000", "Something else unusual", "I can't tell from this what happened, so start with the safe basics.", "Many odd things on a computer are harmless.",
              ["shot", "password", "scan", "help"], None)}

LANGUAGES = {
    "en": {"name": "English", "ask": "What did you notice?", "hint": "Write it your own way. For example: I saw a new login on my email and a verification code appeared on my phone.",
           "secret": "Don't write your password or the code itself.", "tick": "Tick everything that fits", "none": "I didn't recognise a warning sign in that. Tick the closest match below.", "when": "When did you notice it? (optional)", "go": "Investigate",
           "signs": {"login": "A login I don't recognise", "code": "A verification code I didn't ask for", "shared": "I gave someone a password or code", "locked": "I can't get into my account", "link": "I opened a suspicious link or file",
                     "money": "Money or purchases I didn't make", "ransom": "Files won't open, or a message asks for money", "popup": "Strange pop-ups or programs", "sent": "Messages sent that I didn't write", "remote": "Someone controlled my computer", "other": "Something else"}},
    "ne": {"name": "नेपाली", "ask": "तपाईंले के देख्नुभयो?", "hint": "आफ्नै शब्दमा लेख्नुहोस्। जस्तै: मेरो इमेलमा नयाँ लगइन देखियो र फोनमा कोड आयो।",
           "secret": "आफ्नो पासवर्ड वा कोड यहाँ नलेख्नुहोस्।", "tick": "मिल्ने सबैमा चिन्ह लगाउनुहोस्", "none": "मैले यसमा चेतावनीको संकेत चिनिनँ। तल सबैभन्दा मिल्ने छान्नुहोस्।", "when": "कहिले देख्नुभयो? (ऐच्छिक)", "go": "जाँच गर्नुहोस्",
           "signs": {"login": "मैले नचिनेको लगइन", "code": "मैले नमागेको कोड आयो", "shared": "मैले कसैलाई पासवर्ड वा कोड दिएँ", "locked": "म मेरो खातामा जान सक्दिनँ", "link": "मैले शंकास्पद लिङ्क वा फाइल खोलेँ",
                     "money": "मैले नगरेको भुक्तानी वा किनमेल", "ransom": "फाइल खुल्दैन, वा पैसा माग्ने सन्देश", "popup": "अनौठो पप-अप वा प्रोग्राम", "sent": "मैले नलेखेको सन्देश पठाइएको", "remote": "कसैले मेरो कम्प्युटर चलायो", "other": "अरू केही"}},
    "hi": {"name": "हिन्दी", "ask": "आपने क्या देखा?", "hint": "अपने शब्दों में लिखें। जैसे: मेरे ईमेल में नया लॉगिन दिखा और फ़ोन पर कोड आया।",
           "secret": "अपना पासवर्ड या कोड यहाँ न लिखें।", "tick": "जो भी सही हो, उस पर निशान लगाएँ", "none": "मुझे इसमें चेतावनी का संकेत नहीं मिला। नीचे सबसे मिलता विकल्प चुनें।", "when": "आपने कब देखा? (वैकल्पिक)", "go": "जाँच करें",
           "signs": {"login": "ऐसा लॉगिन जिसे मैं नहीं पहचानता/पहचानती", "code": "कोड आया जो मैंने नहीं माँगा", "shared": "मैंने किसी को पासवर्ड या कोड दिया", "locked": "मैं अपने खाते में नहीं जा पा रहा/रही", "link": "मैंने संदिग्ध लिंक या फ़ाइल खोली",
                     "money": "भुगतान या ख़रीदारी जो मैंने नहीं की", "ransom": "फ़ाइलें नहीं खुलतीं, या पैसे माँगने वाला संदेश", "popup": "अजीब पॉप-अप या प्रोग्राम", "sent": "ऐसे संदेश भेजे गए जो मैंने नहीं लिखे", "remote": "किसी ने मेरा कंप्यूटर चलाया", "other": "कुछ और"}},
    "fi": {"name": "Suomi", "ask": "Mitä huomasit?", "hint": "Kirjoita omin sanoin. Esimerkiksi: näin sähköpostissani uuden kirjautumisen ja puhelimeeni tuli vahvistuskoodi.",
           "secret": "Älä kirjoita tähän salasanaasi tai koodia.", "tick": "Valitse kaikki sopivat", "none": "En tunnistanut tekstistä varoitusmerkkiä. Valitse alta lähin vaihtoehto.", "when": "Milloin huomasit sen? (valinnainen)", "go": "Tutki",
           "signs": {"login": "Kirjautuminen, jota en tunnista", "code": "Vahvistuskoodi, jota en pyytänyt", "shared": "Annoin jollekulle salasanan tai koodin", "locked": "En pääse tililleni", "link": "Avasin epäilyttävän linkin tai tiedoston",
                     "money": "Maksuja tai ostoksia, joita en tehnyt", "ransom": "Tiedostot eivät aukea tai viesti vaatii rahaa", "popup": "Outoja ponnahdusikkunoita tai ohjelmia", "sent": "Viestejä, joita en kirjoittanut", "remote": "Joku ohjasi tietokonettani", "other": "Jotain muuta"}}}


def spot(text):
    """Warning signs suggested by a description. Only a suggestion: the person ticks what is right."""
    text = unicodedata.normalize("NFC", text).lower().replace("\u093c", "")  # drop the nukta so both Hindi spellings match
    return [k for k, s in SIGNS.items() if s[5] and re.search(s[5], text)]
