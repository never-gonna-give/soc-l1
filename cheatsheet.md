# SOC L1 Cheatsheet

## Triage 5 ขั้น
รับเคส → อ่าน alert → สอบสวน (ใคร ที่ไหน ทำอะไร เมื่อไร) → ตัดสิน TP/FP → ปิดหรือ escalate พร้อมเหตุผล

## Port ที่พบบ่อย
| Port | บริการ | Port | บริการ |
|---|---|---|---|
| 21 | FTP | 143 / 993 | IMAP / IMAPS |
| 22 | SSH | 389 / 636 | LDAP / LDAPS |
| 23 | Telnet | 443 | HTTPS |
| 25 / 587 / 465 | SMTP | 445 | SMB |
| 53 | DNS | 1433 | MSSQL |
| 67 / 68 | DHCP | 3306 | MySQL |
| 80 | HTTP | 3389 | RDP |
| 88 | Kerberos | 5985 / 5986 | WinRM |
| 110 / 995 | POP3 / POP3S | 8080 | HTTP สำรอง |

## Windows Event ID
| ID | ความหมาย | ID | ความหมาย |
|---|---|---|---|
| 4624 | login สำเร็จ | 4720 | สร้างบัญชี |
| 4625 | login ล้มเหลว | 4732 | เพิ่มเข้า local group |
| 4648 | ใช้ credential ระบุเอง | 4740 | บัญชีถูกล็อก |
| 4672 | สิทธิ์พิเศษ | 1102 | ล้าง Security log |
| 4688 | สร้าง process | 7045 | ติดตั้ง service |
| 4698 | สร้าง scheduled task | 4104 | PowerShell script block |

**Sysmon:** 1 process · 3 network · 8 remote thread · 10 process access · 11 file · 13 registry · 22 DNS

**Logon type:** 2 หน้าเครื่อง · 3 network · 4 batch · 5 service · 7 unlock · 10 RDP

## Linux
```bash
grep "Failed password" /var/log/auth.log
last -a ; lastb
ss -tulnp
ps -eo pid,ppid,user,cmd --forest
crontab -l ; systemctl list-unit-files --state=enabled
find / -perm -4000 -type f 2>/dev/null
ausearch -k <key> -i
```

## Wireshark
```
ip.addr == x.x.x.x
tcp.flags.syn==1 && tcp.flags.ack==0
http.request
dns.qry.name.len > 50
arp.duplicate-address-detected
tls.handshake.type == 1
ftp.response.code == 530
```

## Splunk (SPL)
```spl
index=* "keyword"
| stats count by src_ip
| sort - count
| timechart span=5m count
| table _time host user CommandLine
```

## Elastic (KQL)
```
event.code : 4625 and user.name : "admin"
process.parent.name : "winword.exe"
destination.port : (4444 or 8080)
```

## สัญญาณที่ควร escalate ทันที
- Office หรือ web server สร้าง shell
- `vssadmin delete shadows`
- ล้าง event log
- login สำเร็จหลัง brute force
- เข้าถึง LSASS จาก process แปลก
- สแกนจากเครื่องภายในที่ไม่ใช่ scanner ที่รู้จัก
- ข้อมูลขาออกปริมาณมากไปปลายทางใหม่

## โครงรายงาน
Verdict · Who · What · When (UTC) · Where · Why · IOC · สิ่งที่แนะนำให้ทำ
