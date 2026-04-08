# 🔍 TCP Port Scanner

A multi-threaded TCP port scanner built in Python with interactive input, logging support, and banner grabbing.

Built as part of the **Syntecxhub Cybersecurity Internship Program** — Week 1, Project 1.

---

## 📌 Features

- ✅ Interactive mode — prompts for inputs when run without arguments
- ✅ Multi-threaded scanning using `ThreadPoolExecutor` for fast results
- ✅ Supports single port, port range, and comma-separated port lists
- ✅ Banner grabbing on open ports
- ✅ Real-time progress bar during scanning
- ✅ Color-coded output (green for open, red for closed)
- ✅ Automatic timestamped log file saved after every scan
- ✅ Exception handling for timeouts, resolution errors, and OS errors
- ✅ Summary table with service names at the end of each scan

---

## 🛠️ Requirements

- Python 3.10 or higher
- No external libraries needed — uses only Python standard library

---

## 🚀 Usage

### Interactive Mode (recommended for beginners)
Just run the script with no arguments and it will prompt you for everything:

```bash
python tcp_port_scanner.py
```

You'll be asked for:
- Target host (IP or hostname)
- Port option (single / range / specific / default)
- Timeout and thread count

---

### CLI Mode

```bash
# Scan default ports (1-1024) on a host
python tcp_port_scanner.py scanme.nmap.org

# Scan a single port
python tcp_port_scanner.py 192.168.1.1 -p 80

# Scan a port range
python tcp_port_scanner.py example.com -p 1-1000

# Scan specific ports with custom timeout and threads
python tcp_port_scanner.py example.com -p 22,80,443 -t 2 -w 50
```

### CLI Options

| Option | Description | Default |
|--------|-------------|---------|
| `host` | Target hostname or IP | — |
| `-p, --ports` | Ports to scan (single, range, or comma list) | `1-1024` |
| `-t, --timeout` | Timeout per port in seconds | `1.0` |
| `-w, --workers` | Max concurrent threads | `100` |

---

## 📄 Sample Output

```
────────────────────────────────────────────────────────────
  Target  : 45.33.32.156
  Ports   : 1–1024  (1024 total)
  Threads : 100
  Timeout : 1.0s per port
────────────────────────────────────────────────────────────

  [OPEN]   Port    22
  [OPEN]   Port    80
  Progress: [████████████████████████████████████████] 100.0%  (1024/1024)

════════════════════════════════════════════════════════════
  SCAN COMPLETE  —  45.33.32.156
════════════════════════════════════════════════════════════
  Open    : 2
  Closed  : 1020
  Timeout : 2
  Errors  : 0
  Time    : 12.34s
────────────────────────────────────────────────────────────

  Open Ports:
     22/tcp   ssh            
     80/tcp   http           

  Log saved → scan_20250408_143022.log
════════════════════════════════════════════════════════════
```

---

## 📁 Project Structure

```
Syntecxhub_Port_Scanner/
├── tcp_port_scanner.py   # Main scanner script
└── README.md             # Project documentation
```

---

## 👤 Author

**Sourav**  
Cybersecurity Intern — Syntecxhub  
[LinkedIn](https://www.linkedin.com) | [GitHub](https://www.github.com)

---

## ⚠️ Disclaimer

This tool is intended for **educational purposes only**. Only scan hosts you have explicit permission to scan. Unauthorized port scanning may be illegal in your jurisdiction.
