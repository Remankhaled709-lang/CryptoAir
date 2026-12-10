# CryptoPassport — Unified Full-Stack System (All 4 Modules Linked)

## Modules Integrated
1. **Member 1 (`government/`)**: Real 2048-bit RSA-PSS-SHA256 passport issuance, canonical JSON hashing, key rotation, and Euclidean algorithms (`gcd`, `mod_inverse`).
2. **Member 2 (`citizen/schnorr.py`)**: Real Schnorr Zero-Knowledge Proof engine (keypair generation, commitment, response, and verification).
3. **Member 3 (`airport/`)**: Real ElGamal digital signature (reusing Member 1's `euclidean.py`), single-use session controls, replay attack protection, and live Security Alerts with Notification Bell & Details analysis.
4. **Member 4 (`static/`)**: CryptoPassport Airport Flight Booking portal (Search, Popular Destinations, Bookings, Digital Boarding Pass) unified into the same dark theme and SQLite database.

## How to Run (Windows PowerShell)
```powershell
cd CryptoPassport_Unified_System
py -m pip install cryptography
py test_system.py
py server.py
```
Then open `http://localhost:8000` (opens automatically).

## Pre-Seeded Role Accounts (`cryptopassport.db`)
| Role | Email | Password | What They Can Access |
| :--- | :--- | :--- | :--- |
| **Super Admin** | `reman@egate.gov` | `123456` | **ALL pages** (Flights, Government, Citizen ZKP, e-Gate, Admin Inspector + 🔔 Alerts) |
| **Government Staff** | `gov@egate.gov` | `123456` | **Government Authority ONLY** (Issue/Verify RSA Passports, Rotate Keys) |
| **Border Officer** | `officer@egate.gov` | `123456` | **Airport Inspector ONLY** (ElGamal Keys, Audit Log, 🔔 Security Alerts) |
| **Passenger (Valid)** | `salma@mail.com` | `123456` | Flights & Bookings + My Digital Passport + Airport e-Gate (Unused valid passport `C5520194`) |
| **Passenger (Already Crossed)** | `nadia@mail.com` | `123456` | Flights + Passport + e-Gate (Trying `A9048215` again triggers `REUSED_KEY_REPLAY` alert!) |
| **Passenger (Expired)** | `karim@mail.com` | `123456` | Flights + Passport + e-Gate (Expired passport `E4419022`) |

## Version note (restored build)
- Everything (login, flights & bookings, e-Gate, Admin/Officer Inspector, alerts, clearance, SQLite data, layout and sizes) is the **old v3 version**.
- Only two parts are kept from v38: the **Government** pages (5 pages) and the single-page **Authentication System** (Schnorr ZKP, 2048-bit group).
- Run: `py server.py` from this folder, then open http://127.0.0.1:8000 (all demo passwords are `123456`).
