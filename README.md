# Multi-source `.ovpn` Fetcher (IPSpeed + VPNGate + GitHub + fallbacks)

কয়েকটি পাবলিক সোর্স থেকে `.ovpn` ফাইল সংগ্রহ, ভ্যালিডেট ও নির্দিষ্ট ফোল্ডারে সেভ করার একটি ছোট, মডুলার Python প্রজেক্ট। IPSpeed সোর্সটি SeleniumBase UC Mode ব্রাউজার দিয়ে Cloudflare পাস করে; বাকি সোর্সগুলো সাধারণ HTTPS (requests) দিয়ে কাজ করে, তাই ব্রাউজার ছাড়াও চলে।

## সোর্স তালিকা

`python main.py --list-sources` চালালে পূর্ণ তালিকা দেখা যায়।

**Active (ডিফল্টভাবে চলে):**

| কী | নাম | কীভাবে আনে |
| --- | --- | --- |
| `autoovpn` | AutoOVPN | GitHub `9xN/auto-ovpn` (tree API + raw) |
| `vpngate` | VPNGate | `vpngate.net/api/iphone/` CSV, base64 প্রোফাইল |
| `ipspeed` | IPSpeed | ব্রাউজার UC Mode (Cloudflare) |
| `zoult` | ZoultOVPN | GitHub `Zoult/.ovpn` (এখন 404 দিলে warning দিয়ে স্কিপ) |
| `cynegeirus` | CynegeirusOVPN | GitHub `cynegeirus/public-openvpn-servers` |
| `uploadovpn` | UploadOVPN | পাবলিক এন্ডপয়েন্ট নেই, note দিয়ে স্কিপ |
| `mytaditya` | MYTAdityaOVPN | GitHub `MYTAditya/OVPN-Collection` |

**Fallback (`--include-fallback` বা `--source fallback` দিলে চলে):** `vpnbook`, `riseup`, `coopvpn`, `freeopenvpn`, `freevpnme`, `opentunnel`, `vpnjantit`, `tcpvpn`, `hidessh`, `serverssh`, `computerandmobile`, `github_archives`। এর মধ্যে `coopvpn`, `computerandmobile` ও `github_archives` আসল `.ovpn` ফাইল দেয়। CoopVPN-এর প্রোফাইল অফিসিয়াল LEAP API (`beta.coopvpn.net`) থেকে বানানো হয়: gateway তালিকা + anonymous ক্লায়েন্ট সার্টিফিকেট + CA একত্রে বসিয়ে পূর্ণ `.ovpn` তৈরি হয়। সার্টিফিকেটের মেয়াদ প্রায় ৩ সপ্তাহ; নতুন সার্টিফিকেট চাইলে `--overwrite` দিন। Riseup/FreeOpenVPN/UploadOVPN-এ সরাসরি `.ovpn` ফিড নেই (note-এ কারণ লেখা আছে)।

`--source` বারবার দিয়ে যেকোনো সোর্স বাছা যায়। সোর্স না দিলে (`all`) সব active সোর্স চলে, IPSpeed সবার শেষে।

> IPSpeed সীমা: সাইটটি নিজেই লিখেছে "one file every 10 seconds"। `min_delay` (ডিফল্ট ১২ সেকেন্ড) শুধু IPSpeed-এর জন্য; অন্য সোর্সে `source_delay` (ডিফল্ট ১ সেকেন্ড) ব্যবহৃত হয়।

IPSpeed-এর পাবলিক [Free OpenVPN](https://ipspeed.info/free-openvpn.php) পেজ থেকে `.ovpn` ফাইল সংগ্রহের পুরোনো ফ্লো নিচে বর্ণিত আছে।

> **সীমা ও নীতি:** সাইটটি নিজেই ফাইলগুলো পাবলিকলি দেয়, কিন্তু লিখেছে "one file every 10 seconds"। এই টুল সেই সীমা মেনে চলে (ডিফল্ট ১২ সেকেন্ড + র্যান্ডম বিরতি), কোনো CAPTCHA সলভার সার্ভিস ব্যবহার করে না, এবং Cloudflare চ্যালেঞ্জ পাস না হলে লুপ না করে থেমে যায়। সাইটের ToS/robots নিয়ম মেনে ও নিজ দায়িত্বে ব্যবহার করুন। সাইট কর্তৃপক্ষের অনুমতি বা অফিসিয়াল API থাকলে সেটাই আগে ব্যবহার করুন।

## ফোল্ডার স্ট্রাকচার

```
.
├── main.py                  # CLI এন্ট্রি পয়েন্ট + exit code
├── config.example.json      # সেটিংসের নমুনা (কপি করে config.json বানান)
├── requirements.txt
├── .gitignore
├── README.md
└── ovpn_fetcher/
    ├── config.py            # Settings dataclass, JSON + CLI ওভাররাইড, ভ্যালিডেশন
    ├── logger.py            # কনসোল + রোটেটিং ফাইল লগ
    ├── challenge.py         # Cloudflare challenge / 429 / 403 শনাক্তকরণ
    ├── browser.py           # SeleniumBase UC Mode র‍্যাপার, reconnect, CAPTCHA ক্লিক, in-page fetch
    ├── parser.py            # লিস্টিং পেজ পার্স করে নিরাপদ .ovpn এন্ট্রি বানানো
    ├── sources.py           # সোর্স রেজিস্ট্রি + VPNGate/GitHub/HTML কলেক্টর
    ├── rate_limit.py        # ১০ সেকেন্ড নিয়ম + jitter + pause
    ├── state.py             # state/download_state.json (শেষ ডাউনলোড সময় + ফাইল রেকর্ড)
    # state/clearance.json     # সেভ করা Cloudflare কুকি (কখনো লগ/কমিট হয় না)
    ├── downloader.py        # ব্রাউজার fetch (প্রধান) + requests ফলব্যাক
    ├── validator.py         # .ovpn কনটেন্ট যাচাই + atomic সেভ
    └── pipeline.py          # পুরো ফ্লো: লিস্ট → ফিল্টার → ডাউনলোড → ভ্যালিডেট → সেভ → সামারি
```

## সেটআপ

```bash
# ১) ভার্চুয়াল এনভায়রনমেন্ট
python -m venv .venv
# Windows:
.venv\Scripts\activate
# Linux / macOS:
source .venv/bin/activate

# ২) ডিপেন্ডেন্সি
pip install -r requirements.txt

# ৩) Chrome ও ChromeDriver
#    SeleniumBase প্রথমবার নিজেই ড্রাইভার নামানোর চেষ্টা করে।
#    সমস্যা হলে:
sbase get chromedriver
#    মেশিনে Chrome না থাকলে:
sbase get chromium
#    (অথবা নিজের Chrome/Chromium ইনস্টল করুন)
#    headless মোডে UC Mode কাজ করে না, তাই ডেস্কটপ (display) দরকার।
#    সার্ভারে হলে: sudo apt-get install -y xvfb  →  xvfb-run -a python main.py

# ৪) ঐচ্ছিক কনফিগ
cp config.example.json config.json
```

## কমান্ড

```bash
# সোর্স তালিকা দেখুন
python main.py --list-sources

# সব active সোর্স (IPSpeed সবার শেষে)
python main.py

# শুধু IPSpeed (আগের আচরণ), প্রতি ডাউনলোডে ১২–১৫ সেকেন্ড
python main.py --source ipspeed

# শুধু VPNGate / AutoOVPN / যেকোনো একটি (ব্রাউজার লাগে না)
python main.py --source vpngate --limit 10
python main.py --source autoovpn --limit 10

# একাধিক সোর্স + fallback সোর্স
python main.py --source vpngate --source github_archives --include-fallback

# fallback সবগুলো
python main.py --source fallback --limit 5

# CoopVPN (fallback; অফিসিয়াল LEAP API থেকে .ovpn বানায়)
python main.py --source coopvpn --limit 5

# অন্য সোর্সের রিকোয়েস্টের মাঝের বিরতি (সেকেন্ড)
python main.py --source vpngate --source-delay 2

# সব ফাইল (IPSpeed-এ প্রতি ডাউনলোডের মাঝে ১২–১৫ সেকেন্ড)
python main.py

# প্রথমে শুধু তালিকা দেখুন (কোনো ডাউনলোড নেই)
python main.py --list-only

# প্রথম ৫টি, শুধু Japan
python main.py --limit 5 --country Japan

# আউটপুট ফোল্ডার ও গতি বদল
python main.py --out my_ovpn --min-delay 15 --max-retries 4

# কনফিগ ফাইল ব্যবহার
python main.py --config my_config.json

# চ্যালেঞ্জ ক্লিক পদ্ধতি নিয়ন্ত্রণ: auto | cf | click | handle | none
python main.py --captcha-method auto

# পরিষ্কার IP দরকার হলে প্রক্সি ব্যবহার (HOST:PORT বা USER:PASS@HOST:PORT)
python main.py --proxy 1.2.3.4:8080

# সেভ করা Cloudflare কুকি উপেক্ষা করে নতুন সেশন শুরু
python main.py --fresh

# নিজের Chrome/Chromium বাইনারির পাথ, অথবা SeleniumBase-এর Chrome for Testing
python main.py --binary-location cft

# বেশি ডিটেইল কনসোল লগ
python main.py --verbose

# বিদ্যমান ভালো ফাইল মুছে নতুন করে নামানো
python main.py --overwrite
```

`--min-delay` ১০-এর কম দিলে প্রোগ্রাম শুরুতেই বন্ধ হয়ে যায় (সাইটের নিয়ম রক্ষার জন্য)।

## কীভাবে কাজ করে

1. **ব্রাউজার ওপেন:** headed Chrome + SeleniumBase `SB(uc=True)` এবং ফিক্সড `locale="en"`। UC মোডে SeleniumBase প্রতি রানে নতুন অস্থায়ী প্রোফাইল ব্যবহার করে (`user_data_dir` UC মোডে উপেক্ষা হয়)। তাই সংকেত ধারাবাহিক রাখা হয় এভাবে: একই সেশনে লিস্টিং ও সব ফাইল ডাউনলোড, কোনো UA ওভাররাইড বা প্রক্সি রোটেশন নেই, ফিক্সড locale, একই reconnect ও ধীর গতি। headless মোড ব্যবহার করা হয় না, কারণ UC মোড তখন ধরা পড়ে।
2. **লিস্টিং ওপেন:** প্রথমে `state/clearance.json`-এ সেভ করা Cloudflare কুকি (cf_clearance) ব্রাউজারে বসানো হয়। কুকি কাজ করলে চ্যালেঞ্জ আসেই না। তারপর `sb.uc_open_with_reconnect(url, reconnect_time=4)`। পেজে "Just a moment..." বা `challenge-platform` থাকলে প্রথমে ১০ সেকেন্ড নিজে থেকে ক্লিয়ার হওয়ার অপেক্ষা, তারপর `uc_gui_click_cf()` (Turnstile চেকবক্সে সরাসরি ক্লিক) → কাজ না হলে `uc_gui_click_captcha()` → তারপর `uc_gui_handle_captcha()`। ক্লিকের পর পেজে "Verifying you are human" থাকলে আর ক্লিক না করে অপেক্ষা করা হয়। মোট `challenge_timeout` (৪৫ সেকেন্ড)। এক রাউন্ড ব্যর্থ হলে ব্রাউজার বন্ধ করে নতুন প্রোফাইলে আবার চেষ্টা হয় (`max_challenge_rounds` = ২)। তাও না হলে পুরোনো কুকি মুছে `debug/` এ স্ক্রিনশট + HTML সেভ করে প্রোগ্রাম থেমে যায় — চ্যালেঞ্জ লুপে পড়ে না। সফল হলে কুকি আবার সেভ হয়, যাতে পরের রানে চ্যালেঞ্জ এড়ানো যায়।
3. **পার্সিং:** টেবিলের প্রতিটি `.ovpn` লিংক যাচাই করা হয় — শুধু `https`, অনুমোদিত হোস্ট (`ipspeed.info`), `/ovpn/` প্রিফিক্স, নিরাপদ ফাইলনেম (`IP.ovpn`), ডুপ্লিকেট বাদ।
4. **ডাউনলোড:** ইতিমধ্যে বৈধ ফাইল থাকলে স্কিপ (অথবা `--overwrite`)। প্রতিবার `RateLimiter.wait()` দিয়ে ১২ সেকেন্ড + ০–৩ সেকেন্ড jitter। প্রধান পদ্ধতি: একই ব্রাউজার ট্যাবে `fetch(url, {credentials:"include"})` — তাই কুকি, TLS ও UA লিস্টিং রিকোয়েস্টের সঙ্গে হুবহু মেলে। ব্যর্থ হলে একই কুকি/UA দিয়ে `requests` ফলব্যাক। `cf-mitigated: challenge` বা চ্যালেঞ্জ HTML ফিরলে লিস্টিং পেজ আবার ক্লিয়ার করে রিট্রাই; `429` এলে `Retry-After`/ব্যাকঅফ মেনে অপেক্ষা।
5. **ভ্যালিডেশন:** সাইজ সীমা, বাইনারি নয়, UTF-8, HTML/চ্যালেঞ্জ পেজ নয়, `remote` + `dev` + (`client` বা `tls-client`) আছে কি না। `proto`/CA না থাকলে শুধু সতর্কতা। পাস করলে `.part` ফাইলে লিখে `fsync` + `chmod 600` + atomic `os.replace`।
6. **স্টেট:** `state/download_state.json` এ শেষ ডাউনলোডের সময় ও প্রতিটি ফাইলের sha256/সাইজ/সময় থাকে; রিস্টার্ট করলেও রেট লিমিট ও স্কিপ কাজ করে।

## লগিং ও এরর হ্যান্ডলিং

- কনসোল: INFO। ফাইল: `logs/ovpn_fetcher.log` (ঘুরতে থাকা, প্রতি ফাইল ২MB, ৩টি ব্যাকআপ, DEBUG লেভেল)।
- কুকি কখনো লগ হয় না।
- বড় এরর হলে `debug/<সময়>_listing_failed.html` ও `.png` সেভ হয়।
- প্রতি ফাইলে `max_retries` (ডিফল্ট ৩) বার চেষ্টা, ব্যাকঅফ ৬ → ১২ → ২৪ সেকেন্ড। চ্যালেঞ্জ রিক্লিয়ার আলাদা হিসাব হয়।
- **Exit code:** `0` সফল · `1` কিছু ফাইল ব্যর্থ · `2` কনফিগ/ব্রাউজার সমস্যা · `3` Cloudflare চ্যালেঞ্জ পাস হয়নি · `4` মাঝপথে থামানো হয়েছে · `130` Ctrl+C।

## সাধারণ সমস্যা

| সমস্যা | কারণ / সমাধান |
| --- | --- |
| `ChallengeNotPassed` (exit 3) | IP রেটিং বা চ্যালেঞ্জ কঠিন। কিছুক্ষণ পরে চেষ্টা করুন; `debug/` দেখুন; `--captcha-method handle` চেষ্টা করুন। বারবার দ্রুত চালাবেন না। ডেটাসেন্টার বা VPN IP-তে Cloudflare Turnstile প্রায়ই ফেল করে; সাধারণ হোম/মোবাইল ইন্টারনেট ব্যবহার করুন অথবা `--proxy` দিয়ে পরিষ্কার residential IP দিন (যেমন Novada residential proxy)। |
| `uc_gui_click_captcha` exception | headless মোডে চলে না বা PyAutoGUI নেই। headed display/Xvfb ব্যবহার করুন। |
| Chrome/driver শুরু হচ্ছে না | Chrome ইনস্টল করুন, `sbase get chromedriver` (দরকার হলে `sbase get chromium`) চালান। SeleniumBase-এর নিজের ব্রাউজার চাইলে `sbase get cft` তারপর `--binary-location cft`। Linux-এ PyAutoGUI-র জন্য `python3-tk` দরকার। |
| সব ফাইল "HTML/challenge page" | সেশন ক্লিয়ার হয়নি; `--list-only` দিয়ে দেখুন লিস্টিং ঠিক আসছে কি না। |
| `FileNotFoundError: config.json` | `--config` এ ভুল পাথ; অথবা `cp config.example.json config.json`। |
| GitHub সোর্সে 0 ফাইল | রেপো মুছে/প্রাইভেট হলে বা API রেট লিমিট হলে; `GITHUB_TOKEN` env দিলে লিমিট বাড়ে। `--source` দিয়ে অন্য সোর্স নিন। |
| আউটপুট ফোল্ডার | IPSpeed ফাইল `ovpn_files/` এ থাকে (আগের মতো); অন্য সোর্স `ovpn_files/<সোর্স-কী>/` সাবফোল্ডারে থাকে। |
