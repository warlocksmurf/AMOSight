# AMOSight

This tool is a Bash script designed to detect potential AMOS traces and suspicious activity by automatically running and querying **unified logs**, and organizes results into a structured summary with optional per-query log files. **Note: It only focuses on detection, not removal**

---

## How the Tool Works
**The current predefined queries used in this version:**
1. **OpenDirectory auth (DSCL)**  
     Detects successful authentication attempts via `opendirectoryd`.

1. **system_profiler via TCC**  
     Flags `system_profiler` requests through the TCC (Transparency, Consent, and Control) subsystem.

1. **tccd sensitive kTCCService scopes**  
     Watches for requests to sensitive privacy services such as:
     - `kTCCServiceSystemPolicyAllFiles`
     - `kTCCServiceAccessibility`
     - `kTCCServiceScreenCapture`
     - `kTCCServiceCamera`
     - `kTCCServiceMicrophone`

1. **Suspicious plist files on LaunchDaemons/LaunchAgents**  
     Detects suspicious `.plist` files in `/Library/LaunchDaemons` or `/Library/LaunchAgents`.

1. **Backdoors (.agent/.helper)**  
     Identifies suspicious hidden files in user directories (`/.agent` or `/.helper`).

---

## Usage
Just run it normally `sudo bash amos_hunt.sh`
