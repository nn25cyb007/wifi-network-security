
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


def generate_report(network_name, auth_type, encryption,
                    signal_strength, signal_quality,
                    recommendation, risk_level):

    from datetime import datetime

    report = f"""
========================================
       WIFI SECURITY SCAN REPORT
========================================

Date: {datetime.now().strftime("%d-%m-%Y %H:%M:%S")}

Network Name: {network_name}
Authentication: {auth_type}
Encryption: {encryption}

Signal Strength: {signal_strength}
Signal Quality: {signal_quality}

Security Risk: {risk_level}

Recommendation:
{recommendation}

========================================
             END OF REPORT
========================================
"""

    
    safe_name = re.sub(r'[^\w-]', '_', network_name)

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    filename = f"wifi_report_{safe_name}_{timestamp}.txt"

    with open(filename, "w", encoding="utf-8") as file:
        file.write(report)

    print("\nSecurity report saved successfully!")
    print("File:", filename)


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
             print("Reason:", result.stderr)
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
            auth_type = auth.group(1).strip() if auth else "Not available"

            encryption_type = encryption.group(1).strip() if encryption else "Not available"

            signal_strength = signal_value if signal else "Not available"

            signal_quality = analyze_signal(signal_value) if signal else "Unknown"

            risk_level = risk if auth else "Unknown"

            generate_report(
                 name,
                 auth_type,
                 encryption_type,
                 signal_strength,
                 signal_quality,
                 recommendation if auth else "No recommendation available",
                 risk_level
            )
        
            if count == 0:
                print("\nNo Wi-Fi networks detected.")

    except FileNotFoundError:
         print("Error: Windows Wi-Fi command not found.")

    except subprocess.SubprocessError as error:
         print("Wi-Fi scanning error:", error)

    except Exception as error:
         print("Unexpected error:", error)

    print("\n" + "=" * 50)
    print("              SCAN COMPLETED")
    print("=" * 50)



def main_menu():

    while True:
        print("\n" + "=" * 50)
        print("          WI-FI NETWORK SECURITY SCANNER")
        print("=" * 50)
        print("1. Scan Wi-Fi Networks")
        print("2. About This Project")
        print("3. Exit")
        print("=" * 50)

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





