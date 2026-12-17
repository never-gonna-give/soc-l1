# โมดูล 13 — SIEM Triage for SOC

ใช้ SIEM สอบสวน alert จริง และต่อ log หลายแหล่งเป็น timeline

| # | ห้อง | ระดับ | สิทธิ์ |
|---|---|---|---|
| 13.1 | [Log Analysis with SIEM](https://tryhackme.com/room/loganalysiswithsiem) | medium | ฟรี |
| 13.2 | [Alert Triage With Splunk](https://tryhackme.com/room/alerttriagewithsplunk) | medium | พรีเมียม |
| 13.3 | [Alert Triage With Elastic](https://tryhackme.com/room/alerttriagewithelastic) | medium | พรีเมียม |
| 13.4 | [ItsyBitsy](https://tryhackme.com/room/itsybitsy) | medium | พรีเมียม |
| 13.5 | [Benign](https://tryhackme.com/room/benign) | medium | พรีเมียม |

> คำค้นด้านล่างเป็นตัวอย่าง ชื่อ index และฟิลด์ต้องปรับตามระบบจริง

---

## 13.1 Log Analysis with SIEM

### SIEM ช่วย analyst อย่างไร
รวม log ที่เดียว, ค้นย้อนหลังได้, เชื่อมเหตุการณ์ข้ามแหล่ง, แจ้งเตือนอัตโนมัติ

| แหล่ง | ตอบคำถาม | ตัวอย่างสิ่งที่หา |
|---|---|---|
| Windows | ใคร login, รันอะไร | 4624/4625, Sysmon 1/3/11 |
| Linux | SSH, sudo, cron | `auth.log`, auditd |
| Web | ใครยิง request อะไร | status, URI, User-Agent |

### วิธีคิด
1. เริ่มจากเวลาและ entity ใน alert
2. ขยายช่วงเวลาก่อน-หลัง (เช่น ±30 นาที)
3. pivot ด้วย user, host, IP, process ID, hash
4. เขียน timeline
5. ตอบ: เข้ามาทางไหน ทำอะไร ไปถึงไหน

### เติมเต็มราย task

#### Task 3 · กับดักเรื่องเวลาและการทำ normalization

- เครื่องตั้ง timezone ต่างกันหรือนาฬิกาเพี้ยน timeline จะผิด ใช้ NTP และรายงานเป็น UTC
- แยกเวลาเกิดเหตุกับเวลาที่ SIEM ได้รับ
- normalization ทำให้ `src`, `source_ip`, `client` กลายเป็นฟิลด์เดียว ถ้าค้นไม่เจอให้เช็กชื่อฟิลด์ดิบ

#### Task 4 · ตัวอย่างคำค้น Windows

```spl
index=win source=*Sysmon* EventCode=1 (Image="*\\Temp\\*" OR Image="*\\Public\\*")
index=win source=*Sysmon* EventCode=3 | stats count by Image, DestinationIp, DestinationPort
index=win source=*Security* (EventCode=4625 OR EventCode=4624)
index=win source=*System* EventCode=7045
```

#### Task 5 · ตัวอย่างคำค้น Linux และ osquery

```spl
index=linux source=*auth.log* ("Failed password" OR "Accepted password")
index=linux source=*auth.log* sudo COMMAND=*
index=linux source=*syslog* (CRON OR systemd)
```
**osquery** ถามสถานะเครื่องด้วย SQL เช่น `select * from crontab;` ใช้คู่กับ auditd ซึ่งบันทึกเหตุการณ์

#### Task 6 · สามรูปแบบใน web log

```spl
# brute force (เครื่องมืออย่าง Hydra)
index=web method=POST uri_path="*login*" | stats count by clientip, useragent | where count > 100
# web shell
index=web uri_path="*.php" uri_query="*cmd=*"
# DDoS
index=web | timechart span=1m count by clientip limit=10
```

---

## 13.2 Alert Triage With Splunk

### Initial Access (brute force)
```spl
index=linux "Failed password" OR "Accepted password"
| rex "(?<result>Failed|Accepted) password for (invalid user )?(?<user>\S+) from (?<src>\S+)"
| stats count(eval(result="Failed")) as fail count(eval(result="Accepted")) as ok min(_time) max(_time) by src, user
| where fail > 10
```
ถ้า `ok > 0` = สำเร็จ ให้ดูว่าทำอะไรต่อ

### Persistence
```spl
index=windows (EventCode=4698 OR EventCode=4720 OR EventCode=7045)
| table _time host Account_Name EventCode TaskName Service_Name Message
```
ตั้งคำถาม: ใครสร้าง จาก session ไหน ชี้ไปไฟล์อะไร

### Web shell
```spl
index=web uri_path="*.php" method=POST
| stats count values(status) values(useragent) by clientip, uri_path
| sort count
```
ไฟล์ที่มีคนเรียกน้อยรายในโฟลเดอร์ upload ควรตรวจก่อน แล้วหา process ที่ web server สร้าง

### เติมเต็มราย task

#### Task 2 · ขั้นต่อไปหลังยืนยัน brute force

หาว่าบัญชีที่เข้าได้ทำอะไรต่อ: ใช้ sudo/su ไหม, สร้างบัญชีใหม่ไหม, มี IP นี้บนเครื่องอื่นไหม แล้วเสนอ: บล็อก IP, ล็อกบัญชี, reset รหัส

#### Task 3 · ขั้นต่อไปหลังพบ persistence

เปิดดูคำสั่งของ task → ไฟล์ที่ชี้ไปมาจากไหน → process ไหนสร้าง task → ผู้ใช้นั้น login จากไหน → มีเครื่องอื่นมี task ชื่อเดียวกันไหม

#### Task 4 · รูปแบบ CMS ถูกยึดแล้ววาง web shell

ลำดับที่พบได้: เดารหัสหน้า admin ของ CMS → login ได้ → ใช้ตัวแก้ไขไฟล์ธีม/ปลั๊กอินเขียน web shell → เรียกใช้
```spl
index=web (uri="*wp-login*" OR uri="*admin-ajax*" OR uri="*editor.php*")
| table _time clientip method uri status useragent
| sort 0 _time
```

---

## 13.3 Alert Triage With Elastic

### การโจมตีเว็บ
```
url.path : *upload* and http.request.method : "POST"
url.query : (*union* or *../* or *cmd=*)
```

### กิจกรรมบัญชี
```
event.code : (4720 or 4722 or 4724 or 4732)
event.code : 4625 and source.ip : "203.0.113.7"
```

### การรันคำสั่ง
```
event.code : 1 and process.parent.name : ("w3wp.exe" or "httpd.exe" or "nginx.exe")
process.command_line : (*whoami* or *-enc* or *certutil*)
```
เพิ่มคอลัมน์ `user.name`, `host.name`, `process.parent.command_line`, `process.command_line` แล้วเรียงตามเวลา จะเห็นเรื่องราว

### เติมเต็มราย task

#### Task 2 · เตรียมก่อนค้นใน Kibana

เปิด Discover → เลือก data view ให้ตรง → ตั้งช่วงเวลาตามสถานการณ์ (ถ้าไม่เห็นข้อมูล ให้สงสัยช่วงเวลาก่อน)

#### Task 5 · กรณี PowerShell ที่ไม่มี alert

ไม่มี alert ไม่ได้แปลว่าไม่เกิดอะไร ให้
1. ตีกรอบจาก alert ที่มี (เครื่อง ผู้ใช้ เวลา)
2. ยืนยันต้นทางว่ามาจาก session หรือ web process ใด
3. ตรวจการเปลี่ยนสิทธิ์
4. เชื่อมข้ามแหล่ง log
```
process.name : "powershell.exe" and host.name : "<เครื่อง>"
winlog.event_id : 4104 and host.name : "<เครื่อง>"
```

---

## 13.4 ItsyBitsy (แบบฝึกประยุกต์)

โจทย์คือ alert ว่าอาจมีการสื่อสารกับ C2 สอบสวนใน Kibana

1. ตั้งช่วงเวลาให้ตรงโจทย์
2. ดูค่าที่พบบ่อยและ **พบน้อย** ของ source IP, User-Agent, host
3. User-Agent ที่ไม่ใช่ browser (เช่น เครื่องมือดาวน์โหลดของระบบ) น่าสนใจ
4. ดูปลายทาง — เว็บแชร์ไฟล์/pastebin มักถูกใช้เป็น C2 หรือแหล่ง payload
5. ระบุเครื่อง ผู้ใช้ เวลา และ URL เต็ม

---

## 13.5 Benign (แบบฝึกประยุกต์)

โจทย์คือหาเครื่องที่ติด malware จาก log การสร้าง process (4688) ใน Splunk

```spl
index=<index> EventCode=4688
| stats count by UserName
```
- หา **ชื่อบัญชีเลียนแบบ** (สะกดต่างจากจริงนิดเดียว)
- หาผู้ใช้แผนกที่ไม่ควรรันเครื่องมือระบบ
```spl
index=<index> EventCode=4688 (ProcessName="*schtasks*" OR ProcessName="*certutil*")
| table _time UserName HostName ProcessName CommandLine
```
- ตาม LOLBin ที่ดาวน์โหลดไฟล์ แล้วเก็บ URL และชื่อไฟล์

---

## ทบทวน

1. ได้ alert มาแล้ว pivot ด้วยข้อมูลอะไรได้บ้าง
2. ทำไมค่าที่ "พบน้อย" จึงน่าสนใจ
3. ใน Splunk ถ้าจะดูคำสั่งตามลำดับเวลาใช้คำสั่งอะไร

<details><summary>เฉลย</summary>

1. user, host, IP, process ID, hash, domain, เวลา
2. พฤติกรรมของผู้โจมตีมักไม่เหมือนคนส่วนใหญ่
3. `| sort 0 _time | table _time ... CommandLine`

</details>
