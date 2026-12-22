---
layout: post
title:  "ScreenConnect / Coin Bureau spear phishing"
date:   2026-12-20 12:30:00 +0000
categories: investigations
---

## Key findings

- A spear phishing email attack aimed at a friend contained a fake attachment image which linked to a Google Drive-like landing page.
- The attack vector was a preconfigured ScreenConnect installer masquerading as a Google Drive installer, which would have allowed the attacker to remote control the machine.
- The attacker used Telegram as a notification channel for the attachement being opened, which provides some insight into attribution.
- Altough the original phishing domain is no longer active,  I suspect the attacker pivoted to use a different domain. The Telegram notification infrastructure appears to remain active.

## Technical analysis

### Initial discovery

This spear phishing was brought to my attention by a friend who received a suspicious email.

Rather than a blunt cold email, the attacker first inquired via my friend's business website. After an initial exchange, the attacker sent an email which appeared to have a PDF attachment failing to load, but which was actually a disguised link to `https://prines4[.]com/DrijkwDrive`.

![Phishing email](/assets/2026-12-20-screenconnect-coin-bureau-spear-phishing-media/phishing-email.png)

My friend forwarded me the email and I started to investigate.

### Information gathering

I started with some passive information gathering about the domain, `prines4[.]com`.

WHOIS information tells us that:
- The domain was registered from NameCheap, first on 2025/10/16.
- It's pointing to Cloudfare nameservers.
- Most information has been redacted through Withheld for Privacy LLC.

I couldn't find any other information about the domain online.

Moving on to active information gathering. `dnsrecon` shows 4 DNS records:
- One A record pointing to 188.114.97.2, which is associated with Cloudflare and in-line with the website being hosted behind Cloudflare.
- 3 TXT records for SPF, DMAC and DKIM:
```
2026-12-14T11:42:39.991314+0000 INFO     TXT prines4.com v=spf1 -all
2026-12-14T11:42:39.991420+0000 INFO     TXT _dmarc.prines4.com v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s;
2026-12-14T11:42:40.025868+0000 INFO     TXT _dmarc._domainkey.prines4.com v=DKIM1; p=
```

Enumerating sub-domains with `dnsenum` yielded nothing.

`nmap` did not reveal anything interesting either. It shows 4 ports open: 80, 443, 8080 and 8443 - which is consistent with Cloudflare acting as a proxy.

Using Firefox to get past Cloudflare's checks, I was greeted by a 403 on the root `https://prines4[.]com`. This revealed that the server behind Cloudflare was nginx.

### Landing page

Using Burpsuite as a proxy to intercept requests, I explored the page that the phishing email linked to: `https://prines4[.]com/DrijkwDrive`.

I was greeted with an error message because it detected my VM was not Windows.

![Error message about non-Windows machine](/assets/2026-12-20-screenconnect-coin-bureau-spear-phishing-media/landing-page-windows-error.png)

Looking at the page's HTML and comments, it seemed that if it was a Windows machine it would preview a Google Drive-looking share dialog.

![HTML code of the landing page](/assets/2026-12-20-screenconnect-coin-bureau-spear-phishing-media/landing-page-html.png)

Exploring the page further, I looked at the inlined JS script:
- It starts with the check for a Windows machine, and stops early showing the error page if not.
  - The script simply checks for the user agent, which could easily be bypassed.
- After that, the script sends a Telegram message to a hardcoded channel, using a bot token hardcoded in the script.
	- The message contains the time, user agent, platform, and name of the "document" (`DOCUMENT_DRAFT_2026.pdf`) opened.
- After the Telegram notification is sent, it redirects to `https://prines4[.]com/DrijkwDrive/next.html`.

Bypassing the Windows check (but preventing the Telegram notification), I was able to view the intended page:

![Landing page](/assets/2026-12-20-screenconnect-coin-bureau-spear-phishing-media/landing-page.png)

As an aside, comments in the HTML and script indicated that the whole page was likely entirely AI-generated, and the attacker only did minor edits. For instance, the script even includes a check to ensure the attacker replaced the Telegram bot token:
```
if (TELEGRAM_BOT_TOKEN === 'YOUR_BOT_TOKEN' || TELEGRAM_CHAT_ID === 'YOUR_CHAT_ID') {
    console.warn('⚠️ Telegram not configured — set TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID');
    return Promise.resolve();
}
```

### Second page

I proceeded to inspect the next page, `https://prines4[.]com/DrijkwDrive/next.html`.

It showed a fake Google Drive installation page with a download button pointing to `https://prines4[.]com/DrijkwDrive/ScreenConnect.ClientSetup.msi`

The page contained another JS script which had 2 purposes:
- Check if the user is a bot (looking for user agent keywords like `crawler`, `headless`, etc.) and if so disabling the page.
- Automatically starting the download without user interaction.

### Installer

I inspected the downloaded Microsoft installer. It appeared to be a genuine installer for software called ScreenConnect by ConnectWise, and yielded no matches on VirusTotal / etc.
```
> file ScreenConnect.ClientSetup.msi 
ScreenConnect.ClientSetup.msi: Composite Document File V2 Document, Little Endian, Os: Windows, Version 6.2, MSI Installer, Code page: 1252, Title: Installation Database, Subject: Default, Author: ScreenConnect Software, Keywords: Default, Comments: Default, Template: Intel;1033, Revision Number: {9C42EF5C-499D-BF37-1DAB-64A90D4D8AA8}, Create Time/Date: Wed Dec  2 05:48:16 2026, Last Saved Time/Date: Wed Dec  2 05:48:16 2026, Number of Pages: 200, Number of Words: 2, Name of Creating Application: Windows Installer XML Toolset (3.11.0.1701), Security: 2

> md5sum ScreenConnect.ClientSetup.msi 
6f1bb835dd6f854fdd0d702c905fbf8b  ScreenConnect.ClientSetup.msi

> sha256sum ScreenConnect.ClientSetup.msi 
a251aab09f73b23d7ee238d302f7f1de3cd836677eff734d75b39a44d712eda0  ScreenConnect.ClientSetup.msi
```

However, my research showed that a potential attack vector was that ScreenConnect can generate installers preconfigured for a given server.

I used `msitools` and `7z` to explore the installer:
```
> msiinfo suminfo ScreenConnect.ClientSetup.msi
Title: Installation Database
Subject: Default
Author: ScreenConnect Software
Keywords: Default
Comments: Default
Template: Intel;1033
Revision number (UUID): {9C42EF5C-499D-BF37-1DAB-64A90D4D8AA8}
Created: Wed Dec  2 05:48:16 2026
Last saved: Wed Dec  2 05:48:16 2026
Version: 200 (c8)
Source: 2 (2)
Application: Windows Installer XML Toolset (3.11.0.1701)
Security: 2 (2)

> 7z e -oextracted_screenconnect_7z ScreenConnect.ClientSetup.msi

> ll extracted_screenconnect_7z
total 5808
-rw-rw-r-- 1 kali kali   32767 Dec  2 05:46 Client.en-US.resources
-rw-rw-r-- 1 kali kali    6327 Dec  2 05:46 Client.resources
-rw-rw-r-- 1 kali kali  422968 Dec  2 05:46 ScreenConnect.Client.dll
-rw-rw-r-- 1 kali kali   94264 Dec  2 05:46 ScreenConnect.ClientService.dll
-rw-rw-r-- 1 kali kali  597560 Dec  2 05:46 ScreenConnect.Core.dll
-rw-rw-r-- 1 kali kali  260168 Jul 11 08:45 ScreenConnect.WindowsAuthenticationPackage.dll
-rw-rw-r-- 1 kali kali   73272 Dec  2 05:47 ScreenConnect.WindowsBackstageShell.exe
-rw-rw-r-- 1 kali kali     266 Dec  2 05:38 ScreenConnect.WindowsBackstageShell.exe.config
-rw-rw-r-- 1 kali kali  705592 Dec  2 05:47 ScreenConnect.WindowsClient.exe
-rw-rw-r-- 1 kali kali     266 Dec  2 05:38 ScreenConnect.WindowsClient.exe.config
-rw-rw-r-- 1 kali kali  808504 Dec  2 05:45 ScreenConnect.WindowsCredentialProvider.arm64.dll
-rw-rw-r-- 1 kali kali  857656 Dec  2 05:44 ScreenConnect.WindowsCredentialProvider.dll
-rw-rw-r-- 1 kali kali 1757240 Dec  2 05:46 ScreenConnect.Windows.dll
-rw-rw-r-- 1 kali kali   93752 Dec  2 05:47 ScreenConnect.WindowsFileManager.exe
-rw-rw-r-- 1 kali kali     266 Dec  2 05:38 ScreenConnect.WindowsFileManager.exe.config
-rw-rw-r-- 1 kali kali   95288 Dec  2 05:46 ServiceExeWithoutService
-rw-rw-r-- 1 kali kali   95288 Dec  2 05:46 ServiceExeWithService
-rw-rw-r-- 1 kali kali     966 Dec  2 05:46 system.config
```

My interest was piqued by `system.config`, which proved to be an XML file with configuration for ScreenConnect.

```
> cat extracted_screenconnect_7z/system.config                                 
<?xml version="1.0" encoding="utf-8"?>
<configuration>
    <configSections>
        <section name="ScreenConnect.ApplicationSettings" type="System.Configuration.ClientSettingsSection, System, Version=4.0.0.0, Culture=neutral, PublicKeyToken=b77a5c561934e089" />
    </configSections>
    <ScreenConnect.ApplicationSettings>
        <setting name="ClientLaunchParametersConstraint" serializeAs="String">
            <value>?h=instance-ynifw6-relay.screenconnect.com&amp;p=443&amp;k=BgIAAACkAABSU0ExAAgAAAEAAQBVJMyWpENy6s1Jybe65nn%2fUeIAjaKUsG%2fOO%2f0CTdZaxMKz4lrkB0LdirFEuKe88u%2bNg%2fLG7HlrMlkD7ppoP3KUeuynJmmhhErO3mdfa3qA8nJf9YeXNzkrgp6pp%2fzUIAxPQJc6nLwJPgnn4EhVOFJp5VDkqJIrVD4kJ%2bHUj6oG0w87zMkOiIKhzNP0LO5Ayq19e6%2bN0eDknGSnIVM7jiqd1E%2brfCSnPUsU7j%2f1oqGTNj9Dkt7cD4lRGbUu9ZP8bW%2fdFFfQ2VFACccsPz44yB3wOusHKhxXHxKr7nc7TkqKP77YWqwNFA3gnrrMICpDJU0NKlS05eJqqhi7ZcSeonbZ</value>
        </setting>
    </ScreenConnect.ApplicationSettings>
</configuration>
```

This confirmed that ScreenConnect was preconfigured to connect `instance-ynifw6-relay.screenconnect[.]com` on port 443. This subdomain of `screenconnect[.]com` appears to be part of a managed offerring from ScreenConnect, but I could not get further details about it.

The `k` parameter was a base 64 encoded Windows CryptoAPI RSA public key, which yields an RSA 2048 public key used for connecting to the server:
```
> openssl pkey -pubin -in server_key.pem -text -noout
Public-Key: (2048 bit)
Modulus:
    00:d9:76:a2:9e:c4:65:bb:18:aa:6a:e2:e5:b4:54:
    2a:0d:4d:25:43:2a:20:cc:ba:9e:e0:0d:14:0d:ac:
    5a:d8:be:3f:8a:4a:4e:3b:77:ee:ab:12:1f:57:1c:
    2a:07:eb:3a:f0:1d:c8:38:3e:3f:2c:c7:09:40:51:
    d9:d0:57:14:dd:6f:6d:fc:93:f5:2e:b5:19:51:89:
    0f:dc:de:92:43:3f:36:93:a1:a2:f5:3f:ee:14:4b:
    3d:a7:24:7c:ab:4f:d4:9d:2a:8e:3b:53:21:a7:64:
    9c:e4:e0:d1:8d:af:7b:7d:ad:ca:40:ee:2c:f4:d3:
    cc:a1:82:88:0e:c9:cc:3b:0f:d3:06:aa:8f:d4:e1:
    27:24:3e:54:2b:92:a8:e4:50:e5:69:52:38:55:48:
    e0:e7:09:3e:09:bc:9c:3a:97:40:4f:0c:20:d4:fc:
    a7:a9:9e:82:2b:39:37:97:87:f5:5f:72:f2:80:7a:
    6b:5f:67:de:ce:4a:84:a1:69:26:a7:ec:7a:94:72:
    3f:68:9a:ee:03:59:32:6b:79:ec:c6:f2:83:8d:ef:
    f2:bc:a7:b8:44:b1:8a:dd:42:07:e4:5a:e2:b3:c2:
    c4:5a:d6:4d:02:fd:3b:ce:6f:b0:94:a2:8d:00:e2:
    51:ff:79:e6:ba:b7:c9:49:cd:ea:72:43:a4:96:cc:
    24:55
Exponent: 65537 (0x10001)
```

### 2026/12/20-21 update

As I was writing this report on 2026/12/20, I noticed that `prines4[.]com` no longer served a valid SSL certificate. Upon inspection, it appeared that the SSL certificate used was for another domain, `eirerebaars[.]cc`.

That domain was first registered on 2026/12/15 (a day after my initial investigation). It does not have the same domain registrar (NameSilo LLC) nor privacy service used to hide personal information (PrivacyGuardian.org). It is however protected by Cloudflare, and its root path serves a 404 error from nginx.

On 2026/12/21, `prines4[.]com` stopped loading altogether. It no longer has any DNS records but the domain is still registered.

## Attribution

Since I had information about the destination of the Telegram notifications, I used the valid bot token to explore what information was available.

Telegram's bot API is fairly limited, but I was able to obtain information about the bot, called `vlindafisher1bot`:
```
# https://api.telegram.org/bot9270381580:{REDACTED}/getMe

{
  "ok": true,
  "result": {
    "id": 9270381580,
    "is_bot": true,
    "first_name": "vlindafisher",
    "username": "vlindafisher1bot",
    "active_usernames": [
      "vlindafisher1bot"
    ],
    "can_join_groups": true,
    "can_read_all_group_messages": false,
    "supports_inline_queries": false,
    "needs_inline_query_location": false,
    "supports_guest_queries": false,
    "can_connect_to_business": false,
    "has_main_web_app": false,
    "has_topics_enabled": false,
    "has_topic_sidebar": false,
    "allows_users_to_create_topics": false,
    "can_manage_bots": false,
    "supports_join_request_queries": false
  }
}
```

Looking at the target channel, I discovered it was a private channel called `cbinsiderchat`, which I later confirmed was the private channel associated with a user of the same name. The channel only included 2 members: the bot and `cbinsiderchat`.


```
# https://api.telegram.org/bot9270381580:{REDACTED}/getChat?chat_id=7518355922

{
  "ok": true,
  "result": {
    "id": 7518355922,
    "first_name": "Coin",
    "last_name": "Bureau",
    "username": "cbinsiderchat",
    "type": "private",
    "can_send_gift": true,
    "active_usernames": [
      "cbinsiderchat"
    ],
    "accepted_gift_types": {
      "unlimited_gifts": true,
      "limited_gifts": true,
      "unique_gifts": true,
      "premium_subscription": true,
      "gifts_from_channels": true
    },
    "photo": {
      "small_file_id": "AQADAQADT7IxG26V2EcACAIAA9IBIcABAAM5Y_1gcDYM5D0E",
      "small_file_unique_id": "AQADT7IxG26V2EcAAQ",
      "big_file_id": "AQADAQADT7IxG26V2EcACAMAA9IBIcABAAM5Y_1gcDYM5D0E",
      "big_file_unique_id": "AQADT7IxG26V2EcB"
    },
    "max_reaction_count": 11,
    "accent_color_id": 0
  }
}

# https://api.telegram.org/bot9270381580:{REDACTED}/getChatMember?chat_id=7518355922&user_id=7518355922I

{
  "ok": true,
  "result": {
    "user": {
      "id": 7518355922,
      "is_bot": false,
      "first_name": "Coin",
      "last_name": "Bureau",
      "username": "cbinsiderchat",
      "language_code": "en"
    },
    "status": "member"
  }
}
```

Browsing online, I found 2 other Telegram accounts which seemed related: [cbinsider](https://t.me/cbinsider) and [CoinBureau](https://t.me/CoinBureau). 

I was also able to obtain the bot's profile picture, which a reverse image search shows comes from Coin Bureau:

![cbinsiderchat profile picture](/assets/2026-12-20-screenconnect-coin-bureau-spear-phishing-media/telegram-bot-profile-picture.jpg)

However, this does not prove attribution perfectly. Unfortunately, the ScreenConnect remote control domain being a managed offering from ScreenConnect means it was a dead end.

## Timeline

| Date | Event |
|---|---|
| 2025/10/16 | Phishing domain first registered |
| 2026/12/02 | Preconfigured ScreenConnect installer generated |
| 2026/12/06 | Initial inquiry on my friend’s company website |
| 2026/12/06 – 2026/12/11 | Back-and-forth over email |
| 2026/12/11 | Email with phishing link received |
| 2026/12/14 | Initial investigation |
| 2026/12/20 | Write-up of this report |
| 2026/12/20 | `prines4[.]com` starts serving invalid SSL certificate for eirerebaars[.]cc |
| 2026/12/21 | `prines4[.]com` no longer has DNS records |
| 2026/12/22 | Notifications to registrars, Cloudflare, SceenConnect, Telegram |

## Indicators

Domains:
- Phishing domain: `prines4[.]com`
- ScreenConnect remote control domain: `instance-ynifw6-relay.screenconnect[.]com`
- Potential related phishing domain: `eirerebaars[.]cc`

Accounts:
- Phishing email:
  - Matilda Crossingham / crossinghammatilda@gmail[.]com
- Telegram:
  - Bot account: vlindafisher1bot
  - Main phishing account: cbinsiderchat
  - Related accounts: Coin Bureau / cbinsider

ScreenConnect installer signatures:
```
MD5:
6f1bb835dd6f854fdd0d702c905fbf8b

SHA256:
a251aab09f73b23d7ee238d302f7f1de3cd836677eff734d75b39a44d712eda0
```

ScreenConnect remote control public key:
```
Public-Key: (2048 bit)
Modulus:
    00:d9:76:a2:9e:c4:65:bb:18:aa:6a:e2:e5:b4:54:
    2a:0d:4d:25:43:2a:20:cc:ba:9e:e0:0d:14:0d:ac:
    5a:d8:be:3f:8a:4a:4e:3b:77:ee:ab:12:1f:57:1c:
    2a:07:eb:3a:f0:1d:c8:38:3e:3f:2c:c7:09:40:51:
    d9:d0:57:14:dd:6f:6d:fc:93:f5:2e:b5:19:51:89:
    0f:dc:de:92:43:3f:36:93:a1:a2:f5:3f:ee:14:4b:
    3d:a7:24:7c:ab:4f:d4:9d:2a:8e:3b:53:21:a7:64:
    9c:e4:e0:d1:8d:af:7b:7d:ad:ca:40:ee:2c:f4:d3:
    cc:a1:82:88:0e:c9:cc:3b:0f:d3:06:aa:8f:d4:e1:
    27:24:3e:54:2b:92:a8:e4:50:e5:69:52:38:55:48:
    e0:e7:09:3e:09:bc:9c:3a:97:40:4f:0c:20:d4:fc:
    a7:a9:9e:82:2b:39:37:97:87:f5:5f:72:f2:80:7a:
    6b:5f:67:de:ce:4a:84:a1:69:26:a7:ec:7a:94:72:
    3f:68:9a:ee:03:59:32:6b:79:ec:c6:f2:83:8d:ef:
    f2:bc:a7:b8:44:b1:8a:dd:42:07:e4:5a:e2:b3:c2:
    c4:5a:d6:4d:02:fd:3b:ce:6f:b0:94:a2:8d:00:e2:
    51:ff:79:e6:ba:b7:c9:49:cd:ea:72:43:a4:96:cc:
    24:55
Exponent: 65537 (0x10001)
```

## Notifications

On 2026/12/22 I notified:
- NameCheap & NameSilo as the registrars for the phishing domains.
- Withheld for Privacy LLC and PrivacyGuardian.org as the privacy services used for the phishing domains.
- Cloudflare for serving both domains.
- ScreenConnect for managed remote control domain.
- Telegram for the 2 accounts involved.
