# Cisco Packet Tracer Demonstration Guide

> **Important:** Cisco Packet Tracer simulation and the NetSentinel AI Python ML pipeline are separate educational modules. NetSentinel AI generates Cisco IOS ACL configurations from detected alerts for **manual** application and verification inside Packet Tracer.

## 1. Topology Setup in Cisco Packet Tracer
- **1 × Cisco 2911 Router** (`Edge-Router-01`)
- **2 × Cisco 2960 Switches** (`SW-DMZ` connected to `G0/0`, `SW-LAN` connected to `G0/1`)
- **1 × Server** (`SRV-WebPortal`, IP `10.0.30.10/24`, Gateway `10.0.30.1`)
- **2 × PCs** (`PC-Authorized` `10.0.10.101/24` and `PC-Attacker` `10.0.10.102/24`, Gateway `10.0.10.1`)

## 2. Router Base Configuration
```ios
enable
configure terminal
interface GigabitEthernet0/0
 ip address 10.0.30.1 255.255.255.0
 no shutdown
exit
interface GigabitEthernet0/1
 ip address 10.0.10.1 255.255.255.0
 no shutdown
end
```

## 3. Before-Mitigation Connectivity Test
On `PC-Attacker` (`10.0.10.102`):
```
ping 10.0.30.10
```
Expected result: **Replies succeed (0% loss)**.

## 4. Apply Generated ACL from NetSentinel AI
1. In NetSentinel AI, detect or review the alert for the suspicious IP (e.g. `10.0.10.102` or an external IP).
2. Open **Mitigation Centre → Cisco IOS ACL Generator**, select the alert, confirm the router interface (`GigabitEthernet0/1`) and direction (`in`), and generate/copy the commands:
   ```ios
   configure terminal
   access-list 101 deny ip host 10.0.10.102 any log
   access-list 101 permit ip any any
   interface GigabitEthernet0/1
    ip access-group 101 in
   end
   ```

## 5. After-Mitigation Verification Test
- Run `ping 10.0.30.10` from `PC-Attacker` (`10.0.10.102`) → **Blocked (`Destination host unreachable`)**.
- Run `ping 10.0.30.10` from `PC-Authorized` (`10.0.10.101`) → **Succeeds**.
- Run `show access-lists 101` on `Edge-Router-01` → verify the `deny` rule match counter incremented.
- Return to **Mitigation Centre** and mark the ACL record as **Verified in Testing** with your test notes.
