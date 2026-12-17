# โมดูล 8 — Web Security Monitoring

เว็บคือประตูหน้าขององค์กร: รู้โครงสร้าง จับการโจมตี หา web shell และรับมือ DDoS

| # | ห้อง | ระดับ | สิทธิ์ |
|---|---|---|---|
| 8.1 | [Web Security Essentials](https://tryhackme.com/room/websecurityessentials) | easy | ฟรี |
| 8.2 | [Detecting Web Attacks](https://tryhackme.com/room/detectingwebattacks) | easy | ฟรี |
| 8.3 | [Detecting Web Shells](https://tryhackme.com/room/detectingwebshells) | easy | พรีเมียม |
| 8.4 | [Detecting Web DDoS](https://tryhackme.com/room/detectingwebddos) | easy | พรีเมียม |

---

## 8.1 Web Security Essentials

### โครงสร้างเว็บ
```
Browser → DNS → CDN → WAF → Load Balancer → Web Server (Nginx/Apache/IIS)
                                              → Application → Database
```

### ป้องกัน 3 ระดับ
| ระดับ | ทำอะไร |
|---|---|
| Application | ตรวจ input, ใช้ prepared statement, จัดการ session, patch library |
| Web server | ปิด directory listing, ซ่อนเวอร์ชัน, เปิด access log, จำกัด method |
| Host | patch OS, สิทธิ์ต่ำสุดให้บัญชีเว็บ, EDR/antivirus, firewall |

### ระบบป้องกัน
- **CDN** — กระจายเนื้อหา รับแรง traffic ซ่อน IP จริง
- **WAF** — ตรวจ HTTP request ตามกฎ (เช่น OWASP Core Rule Set)
- **Antivirus** — จับไฟล์อันตรายที่ถูกอัปโหลด

### รูปแบบ access log
```
203.0.113.7 - - [01/Mar/2026:10:12:33 +0000] "GET /index.php?id=1 HTTP/1.1" 200 5123 "-" "Mozilla/5.0"
 IP ต้นทาง          เวลา                         method path                  status ขนาด referer user-agent
```
> log ทั่วไป **ไม่เก็บ body ของ POST** ต้องใช้ WAF log, application log หรือ PCAP ช่วย

### เติมเต็มราย task

#### Task 2 · ทำไมเว็บจึงเป็นเป้า

เปิดให้ทุกคนเข้าถึง เชื่อมกับฐานข้อมูล และโค้ดเปลี่ยนบ่อย ตัวอย่างเหตุจริง: Equifax (2017, Apache Struts), Log4Shell (2021), MOVEit (2023)

#### Task 3 · องค์ประกอบของบริการเว็บ

| ส่วน | หน้าที่ |
|---|---|
| Application | โค้ดและเนื้อหา |
| Web server (Apache, Nginx, IIS) | รับคำขอ HTTP ส่งคำตอบ |
| Host machine | OS ที่รันทั้งหมด |

#### Task 5 · รายละเอียด CDN, WAF, AV

- **CDN:** ซ่อน IP ต้นทาง, รับมือ DDoS, บังคับ HTTPS, มักมี WAF ในตัว
- **WAF:** มีแบบ cloud, host และ network ตัดสินจาก signature, พฤติกรรม, ตำแหน่ง/ชื่อเสียง IP หรือกฎกำหนดเอง
- **AV:** ตรวจไฟล์ที่อัปโหลดและไฟล์บน server แต่จับ web shell ที่ดัดแปลงได้ไม่แน่นอน

---

## 8.2 Detecting Web Attacks

### ฝั่ง client (เล็งผู้ใช้ — log ของ server เห็นได้จำกัด)
XSS, CSRF, Clickjacking

### ฝั่ง server
| การโจมตี | ร่องรอยใน request |
|---|---|
| SQL Injection | `'`, `UNION SELECT`, `OR 1=1`, `SLEEP(`, `information_schema` |
| Command Injection | `;`, `\|`, `&&`, `$(`, `whoami`, `cat /etc/passwd` |
| Path Traversal / LFI | `../`, `%2e%2e%2f`, `/etc/passwd`, `php://filter` |
| Brute force | POST `/login` จำนวนมากจาก IP เดียว |
| Directory fuzzing | 404 รัว ๆ, User-Agent ของเครื่องมือ |
| XSS | `<script>`, `onerror=` |
| IDOR | ไล่เลข ID ต่อเนื่อง |

ถอด URL encoding ก่อนอ่านเสมอ (`%27` = `'`, `%20` = เว้นวรรค)

### อ่าน log แล้วตัดสินว่าสำเร็จไหม
- status 200 และขนาด response ใหญ่ผิดปกติหลังพยายาม SQLi → อาจข้อมูลหลุด
- brute force ตามด้วย 302 ไปหน้า dashboard → login ได้
- 500 รัว ๆ → กำลังลอง payload

### คำสั่งช่วยคัด
```bash
grep -Ei "union.+select|or\+1=1|\.\./|/etc/passwd|<script" access.log
awk '{print $1}' access.log | sort | uniq -c | sort -nr | head
awk '$9==404 {print $1}' access.log | sort | uniq -c | sort -nr | head
```

### ระดับเครือข่ายและ WAF
PCAP เห็น body และ header ครบ (ถ้าไม่เข้ารหัสหรือถอดรหัสได้) ส่วน WAF ตรวจและบล็อกด้วยกฎ เช่น บล็อก User-Agent ของเครื่องมือโจมตี หรือ path ที่ไม่ควรเข้าถึง

### เติมเต็มราย task

#### Task 2 · การโจมตีฝั่ง client

| ชนิด | ทำอะไร |
|---|---|
| XSS | ฝังสคริปต์ให้รันใน browser ของคนอื่น |
| CSRF | หลอก browser ที่ login อยู่ให้ส่งคำสั่งแทน |
| Clickjacking | ซ้อนปุ่มล่องหนให้กดผิดเป้า |

ข้อจำกัดของ SOC: สิ่งที่เกิดใน browser มักไม่ลง log ของ server ต้องอาศัย CSP report, EDR หรือรายงานผู้ใช้

#### Task 5 · ตรวจจาก traffic

```
http.request.method == "POST"
http.request.uri contains "login"
http.user_agent contains "sqlmap"
```
Follow HTTP Stream เพื่อดู body ของ POST และคำตอบของ server ซึ่ง access log ไม่มี ช่วยยืนยันว่าโจมตีสำเร็จไหม

#### Task 6 · กฎ WAF, challenge และ threat intel

- กฎตัวอย่าง (รูปแบบสมมติ): ถ้า User-Agent มี `sqlmap` → block
- **Challenge-response:** CAPTCHA หรือ JS challenge แยกคนกับ bot โดยไม่บล็อกทันที
- ใส่ IOC จาก threat intel (IP, User-Agent) ลงกฎ และใช้ชุดกฎสำเร็จรูปตาม OWASP

---

## 8.3 Detecting Web Shells

### Web shell คือ
สคริปต์บน web server ที่รับคำสั่งผ่าน HTTP แล้วรันบนเครื่อง มักเกิดหลังช่องโหว่ file upload หรือ RCE ใช้ทั้งเป็น initial access และ persistence

ตัวอย่างโครงสร้างที่ควรจำให้ได้ (PHP)
```php
<?php system($_GET['cmd']); ?>
```
ฟังก์ชันที่ต้องสงสัย: `eval`, `system`, `exec`, `shell_exec`, `passthru`, `assert`, `base64_decode` (PHP) และ `eval`/`Process.Start` (ASPX)

### ตรวจจาก log
- POST/GET ไปไฟล์ในโฟลเดอร์ upload เช่น `/uploads/x.php`
- ไฟล์ที่เพิ่งปรากฏและมีคนเรียกแค่ IP เดียว
- query string มีคำสั่ง (`?cmd=id`)
- User-Agent แปลก, ไม่มี referer

### ตรวจนอกเหนือจาก log
```bash
find /var/www -name "*.php" -mtime -7
grep -rEn "eval\(|system\(|shell_exec\(|base64_decode\(" /var/www
ausearch -k webshell        # ถ้าตั้ง auditd rule ไว้
```
- File integrity monitoring
- **process ของ web server (`www-data`, `w3wp.exe`) สร้าง shell** เช่น `bash`, `cmd.exe`, `whoami` — สัญญาณที่แรงมาก

### สอบสวน
หาเวลาที่ไฟล์ถูกสร้าง → ดู request ก่อนหน้า (ช่องทางอัปโหลด) → ไล่คำสั่งที่รันผ่าน shell → หา persistence อื่นและการเคลื่อนที่ต่อ → ลบ shell **และปิดช่องโหว่**

### เติมเต็มราย task

#### Task 2 · ตัวอย่างที่พบจริง

- **Hafnium / ProxyLogon (2021):** เจาะ Exchange แล้ววาง web shell
- กลุ่ม ransomware อย่าง **Conti** ใช้ web shell เป็นจุดยืนก่อนขยายในเครือข่าย

#### Task 4 · HTTP method และ auditd

| method | ใช้ปกติ | ถูกใช้ในทางผิด |
|---|---|---|
| GET | อ่านหน้า | ส่งคำสั่งใน query string |
| POST | ส่งฟอร์ม | ส่งคำสั่งใน body, อัปโหลด shell |
| PUT | อัปโหลดไฟล์ผ่าน API | วางไฟล์ |
| DELETE | ลบ | ลบหลักฐาน |
| OPTIONS / HEAD | ถามความสามารถ | สำรวจเป้า |

```bash
sudo auditctl -w /var/www/html -p wa -k webroot     # ใครเขียนไฟล์ใน web root
sudo ausearch -k webroot -i
```
จับคู่เวลาจาก access log กับ auditd จะเห็นว่า request ใดทำให้เกิดไฟล์หรือคำสั่ง แล้วรวมใน SIEM

#### Task 5 · ดูไฟล์ชื่อแปลกและ traffic

```bash
find /var/www -type f -newer /var/www/html/index.php
ls -lat /var/www/html/uploads
```
```
http.request.method == "POST" && http.request.uri contains ".php"
http.request.uri contains "cmd="
```
ชื่อที่น่าสงสัย: สุ่ม, ซ่อน (ขึ้นต้นด้วยจุด), เลียนแบบไฟล์ระบบ, นามสกุลซ้อน

---

## 8.4 Detecting Web DDoS

### DoS กับ DDoS
DoS มาจากแหล่งเดียว ส่วน DDoS มาจากหลายแหล่ง (มักเป็น botnet)

| ชั้น | ตัวอย่าง |
|---|---|
| Volumetric | UDP flood, DNS amplification |
| Protocol | SYN flood |
| Application (L7) | HTTP flood, Slowloris, เรียกหน้า search/login ถี่ ๆ |

**แรงจูงใจ:** รีดไถ, ประท้วง (hacktivism), แข่งขันทางธุรกิจ, เบี่ยงความสนใจจากการเจาะอย่างอื่น

### ร่องรอยใน log
- request ต่อวินาทีพุ่งผิดปกติ
- หลาย IP ยิง path เดียวกัน (โดยเฉพาะหน้าที่กินทรัพยากร)
- User-Agent ซ้ำกันหรือดูปลอม
- status `503`, `429`, เวลาตอบสนองสูง

```spl
index=web
| timechart span=1m count by status
```
```spl
index=web
| stats count dc(uri_path) as paths by clientip, useragent
| sort - count
```

### รับมือ
CDN ดูดซับ traffic, rate limiting, WAF rule, CAPTCHA/JS challenge, บล็อกตาม IP/ASN/ประเทศชั่วคราว, ติดต่อผู้ให้บริการ

> ต้องแยกจาก traffic จริงที่พุ่งเพราะโปรโมชันหรือข่าว

### เติมเต็มราย task

#### Task 3 · ตัวอย่างเหตุจริง

botnet Mirai โจมตี Dyn (2016) ทำให้เว็บใหญ่หลายแห่งเข้าไม่ได้ และ GitHub เจอการโจมตีแบบ memcached amplification (2018)

#### Task 4 · ทรัพยากรที่ถูกเล็ง และหน้าตา log

เป้าที่กินทรัพยากรสูง: หน้า login, ค้นหา, สมัครสมาชิก, ตะกร้า, API ที่คิวรีฐานข้อมูล
```
198.51.100.1 "GET /search?q=a1 HTTP/1.1" 200 4.812s
198.51.100.2 "GET /search?q=a2 HTTP/1.1" 200 5.103s
198.51.100.3 "GET /search?q=a3 HTTP/1.1" 503 0.001s
```
เวลาตอบเพิ่มขึ้นแล้วกลายเป็น 503 คือ server รับไม่ไหว

#### Task 6 · ป้องกันสามชั้น และการหลบของผู้โจมตี

- **แอป:** เขียนโค้ดให้คิวรีเบา, cache, CAPTCHA/challenge, จำกัดอัตราต่อผู้ใช้
- **เครือข่าย/โครงสร้าง:** CDN, WAF, load balancer
- **ขนาดใหญ่:** บริการกรอง DDoS (scrubbing), anycast
- ผู้โจมตีหลบด้วยการยิง URL สุ่ม parameter ให้ cache ไม่ทำงาน, ปลอม User-Agent, กระจาย IP หรือยิงตรง IP ต้นทางข้าม CDN

---

## ทบทวน

1. ทำไม access log อย่างเดียวอาจไม่พอตรวจ SQLi ผ่าน POST
2. `w3wp.exe` สร้าง `cmd.exe /c whoami` บ่งบอกอะไร
3. status code ไหนบอกว่าโดนจำกัดอัตรา

<details><summary>เฉลย</summary>

1. ไม่เก็บ body
2. น่าจะมี web shell บน IIS
3. 429

</details>
