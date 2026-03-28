# Ransomware Protection System

[![Python](https://img.shields.io/badge/Python-3.8%2B-blue)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

## Overview

The **Ransomware Protection System** is a comprehensive, real-time defense solution against ransomware attacks. It combines advanced monitoring, machine learning-based detection, behavioral analysis, honeypots, and proactive prevention mechanisms to protect critical files and systems. The system includes automated backups, file quarantine, access controls, and a web-based dashboard for monitoring and management.

Built with Python, it leverages filesystem and network monitoring, ML models for entropy/pattern detection, and Flask for a user-friendly interface.

## Key Features

- **Real-time Filesystem Monitoring**: Detects suspicious file operations (mass encryption, renaming) using watchdog.
- **Network Traffic Analysis**: Monitors for C2 communications using packet sniffing.
- **Machine Learning Detection**: Entropy analysis and behavioral ML models to identify ransomware patterns.
- **Honeypot Decoy Files**: Traps ransomware with fake files to study and block attacks.
- **Behavioral Analysis**: Tracks processes exhibiting ransomware signatures.
- **Prevention Mechanisms**:
  - File access controls
  - Automatic quarantine of suspicious files
  - Self-destruct for honeypots if tampered
- **Automated Backups**: Shadow backups of critical files for quick recovery.
- **Web Dashboard**: Flask-based UI for logs, alerts, status, and configuration.
- **SQLite Persistence**: Stores events, detections, and configurations.

## Architecture

```
ransomware-protection-system/
├── src/
│   ├── backup/          # BackupManager for snapshots
│   ├── detection/       # MLDetector, BehaviorAnalyzer, HoneypotManager
│   ├── monitor/         # FilesystemMonitor, NetworkMonitor
│   └── prevention/      # FileAccessControl, QuarantineManager, SelfDestruct
├── src/web/             # Flask app.py, templates, static, instance/db
├── logs/                # access_control.log, ransomware_detection.log
└── instance/db          # SQLite DB
```

## Prerequisites

- Python 3.8+
- Git

## Installation

1. Clone the repository:
   
```
   git clone https://github.com/srivardhan850/ransomware-protection-system.git
   cd ransomware-protection-system
   
```

2. Install dependencies (if requirements.txt available):
   ```
   pip install -r requirements.txt
   ```
   *Common deps: flask, flask-sqlalchemy, watchdog, scapy, scikit-learn, numpy, psutil*

3. Initialize database (via web/app.py or manually).

## Usage

1. Start the protection system:
   ```
   python main.py  # Or from src/web/app.py
   ```

2. Access web dashboard:
   Open http://localhost:5000

3. Configure monitors, ML models, honeypots via UI.

## Dashboard Screenshots

*(Add screenshots of logs, alerts, file list)*

## Contributing

1. Fork the repo
2. Create branch: `git checkout -b feature/YourFeature`
3. Commit: `git commit -m 'Add feature'`
4. Push: `git push origin feature/YourFeature`
5. Open PR

## License

MIT License - see [LICENSE](LICENSE) file.

## Authors

- srivardhan850

## Support

Report issues at GitHub repo.

