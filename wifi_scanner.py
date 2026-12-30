
import subprocess
import re
def analyze_signal(signal_text):

    match = re.search(r"(\d+)%", signal_text)

    if not match:
        return "Unknown"

    strength = int(match.group(1))

    if strength >= 80:
        return "Strong"

    elif strength >= 50:
        return "Medium"

    else:
        return "Weak"


def security_recommendation(auth_type):

    security = auth_type.upper()

    if "WPA3" in security:
        return "Good protection. Keep your router updated."

    elif "WPA2" in security:
        return "Use a strong password and update router firmware."

    elif "WEP" in security:
        return "WARNING: WEP is outdated. Upgrade to WPA2 or WPA3."

    elif "OPEN" in security:
        return "WARNING: No password protection. Avoid sensitive activities."

    else:
        return "Security type unclear. Check router settings."


def security_risk(auth_type):

    security = auth_type.upper()

    if "WPA3" in security:
        return "LOW RISK"

    elif "WPA2" in security:
        return "MEDIUM RISK"

    elif "WEP" in security or "OPEN" in security:
        return "HIGH RISK"

    else:
        return "UNKNOWN RISK"


def scan_wifi():

    print("\n" + "=" * 50)
    print("          WIFI NETWORK SECURITY SCANNER")
    print("=" * 50)

    try:
        result = subprocess.run(
            ["netsh", "wlan", "show", "networks", "mode=bssid"],
            capture_output=True,
            text=True,
            errors="replace"
        )

        output = result.stdout

        if result.returncode != 0:
            print("Unable to scan Wi-Fi networks.")
            return

        networks = re.split(r"(?m)^\s*SSID \d+\s*:", output)

        count = 0

        for network in networks[1:]:

            name = network.splitlines()[0].strip()

            auth = re.search(
                r"Authentication\s*:\s*(.*)", network
            )

            encryption = re.search(
                r"Encryption\s*:\s*(.*)", network
            )

            signal = re.search(
                r"Signal\s*:\s*(.*)", network
            )

            count += 1

            print(f"\nNetwork {count}: {name}")
            print("-" * 35)

            print("Authentication:",
                  auth.group(1).strip() if auth else "Not available")
            if auth:
                 recommendation = security_recommendation(
                           auth.group(1).strip()
                                    )
                 print("Recommendation:", recommendation)
                 risk = security_risk(auth.group(1).strip())
                 print("Security Risk:", risk)
            print("Encryption:",
                  encryption.group(1).strip() if encryption else "Not available")

            if signal:
                 signal_value = signal.group(1).strip()

                 print("Signal:", signal_value)
                 print("Signal quality:", analyze_signal(signal_value))
            else:
                 print("Signal: Not available")
                 print("Signal quality: Unknown")

            if auth:
                security = auth.group(1).strip().upper()

                if "OPEN" in security:
                    print("Security status: WARNING - Open network")
                elif "WPA3" in security:
                    print("Security status: WPA3 detected")
                elif "WPA2" in security:
                    print("Security status: WPA2 detected")
                else:
                    print("Security status: Check authentication type")

        if count == 0:
            print("\nNo Wi-Fi networks detected.")

    except Exception as error:
        print("Error:", error)

    print("\n" + "=" * 50)
    print("              SCAN COMPLETED")
    print("=" * 50)



def main_menu():

    while True:
        print("\n" + "=" * 45)
        print("       WIFI NETWORK SECURITY SCANNER")
        print("=" * 45)

        print("1. Scan WiFi Network")
        print("2. About This Project")
        print("3. Exit")

        choice = input("\nEnter your choice (1-3): ")

        if choice == "1":
            scan_wifi()

        elif choice == "2":
            print("\nABOUT THIS PROJECT")
            print("This project scans WiFi network information.")
            print("It checks:")
            print("- Authentication type")
            print("- Encryption type")
            print("- Signal strength")
            print("- Security recommendations")

        elif choice == "3":
            print("\nThank you for using WiFi Scanner!")
            break

        else:
            print("\nInvalid choice. Please enter 1, 2 or 3.")


if __name__ == "__main__":
    main_menu()





