# SSH Brute-Force Detection

A Python-based project to detect SSH brute-force attacks by analysing authentication logs in a controlled Kali Linux lab.

## Project Overview

This project simulates an SSH brute-force attack using Hydra against an OpenSSH server and analyses the resulting authentication logs using Python.

## What This Project Does

1. Sets up an SSH server using OpenSSH.
2. Simulates a brute-force attack using Hydra.
3. Captures SSH authentication logs.
4. Analyses logs using a Python script.
5. Counts failed login attempts per IP address.
6. Classifies attack severity (Low / Moderate / High).
7. Detects successful logins.

## Files

- detect_bruteforce.py – Python script for analysing SSH authentication logs.
- real_attack.log – SSH authentication log captured during the lab simulation.

## Example Output

Attacker IP: 127.0.0.1
Number of Attempts: 4
Time Range: Dec 08 01:59:55 to Dec 08 01:59:56
Type of Brute Force: Low-Intensity Login Attack

Successful Login Detected!
Success IP: 127.0.0.1
Success Time: Dec 08 01:59:54

## How to Run

python3 detect_bruteforce.py

## Tools Used

- Kali Linux
- OpenSSH
- Hydra
- Python
- Linux Authentication Logs

## Disclaimer

This project was conducted in a controlled lab environment for educational and cybersecurity learning purposes only.

## Project Output

![SSH Brute Force Detection Output](ssh-bruteforce-output.png)
