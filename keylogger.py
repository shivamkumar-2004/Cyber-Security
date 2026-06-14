import psutil
import argparse
import textwrap
from colorama import init, Fore
from datetime import datetime

# Try to import tabulate for better tables
try:
    from tabulate import tabulate
    USE_TABULATE = True
except ImportError:
    USE_TABULATE = False

# Initialize colorama
init(autoreset=True)

# Suspicious keywords to detect keyloggers
keylogger_signatures = [
    "keylogger", "klg", "logger", "spy", "hook", "capture",
    "record", "keyboard", "steal", "input"
]

# Wrap long text for clean formatting
MAX_WIDTH = 120
def wrap(text):
    if not text:
        return ""
    return "\n".join(textwrap.wrap(text, MAX_WIDTH))


def detect_keyloggers():
    suspicious = []

    for proc in psutil.process_iter(['pid', 'name', 'cmdline']):
        try:
            name = (proc.info['name'] or "").lower()
            cmdline = " ".join(proc.info['cmdline']) if proc.info['cmdline'] else ""
            cmd_low = cmdline.lower()

            # Detection based on signatures
            for key in keylogger_signatures:
                if key in name or key in cmd_low:
                    irregularities = []

                    if len(cmdline) > 200:
                        irregularities.append("Long Cmdline")
                    if "temp" in cmd_low or "appdata" in cmd_low:
                        irregularities.append("Suspicious Path")
                    if "dll" in cmd_low:
                        irregularities.append("DLL Injection?")
                    if "hook" in cmd_low:
                        irregularities.append("Keyboard Hook")

                    suspicious.append({
                        "PID": proc.info['pid'],
                        "Process Name": proc.info['name'],
                        "Command Line": wrap(cmdline),
                        "Irregularities": wrap(", ".join(irregularities) if irregularities else "None")
                    })
                    break

        except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess):
            continue

    return suspicious


def save_to_log(data):
    with open("keylogger_log.txt", "a") as f:
        f.write(f"\n\n[SCAN: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}]\n")
        if data:
            for row in data:
                f.write(
                    f"PID: {row['PID']}\n"
                    f"Name: {row['Process Name']}\n"
                    f"Issues: {row['Irregularities']}\n"
                    f"Cmd: {row['Command Line']}\n\n"
                )
        else:
            f.write("No suspicious keylogger processes detected.\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Enhanced Keylogger Detector")
    parser.add_argument("--log", action="store_true", help="Save output to keylogger_log.txt")
    args = parser.parse_args()

    print(Fore.CYAN + "🔍 Scanning for suspicious keylogger processes...\n")

    results = detect_keyloggers()

    if results:
        print(Fore.RED + "⚠️ Potential Keylogger-Like Processes Found:\n")

        for row in results:
            print(Fore.YELLOW + "-----------------------------------------------------------")
            print(Fore.CYAN + f"PID: {row['PID']}")
            print(Fore.CYAN + f"Process Name:\n{row['Process Name']}")
            print(Fore.CYAN + f"Command Line:\n{row['Command Line']}")
            print(Fore.CYAN + f"Irregularities:\n{row['Irregularities']}")
            print(Fore.YELLOW + "-----------------------------------------------------------\n\n\n")  # 3-line gap

    else:
        print(Fore.GREEN + "✅ No suspicious keylogger processes detected.")

    if args.log:
        save_to_log(results)
        print(Fore.BLUE + "\n📁 Results saved to keylogger_log.txt")
