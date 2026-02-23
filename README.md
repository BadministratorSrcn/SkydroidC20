# Skydroid C20 Camera Control Library

Python library for controlling the Skydroid C20 camera/gimbal payload, reverse-engineered from the official **SkydroidCameraFPV** Android APK.

## ⚠️ Disclaimer

This library was created through reverse engineering for research and interoperability purposes. Protocol details were extracted from DEX bytecode analysis — **not all commands have been physically tested**. Use at your own risk.

## How It Was Made

1. **APK Extraction** — Unzipped the SkydroidCameraFPV APK to get `classes.dex`, `classes2.dex`, `classes3.dex`
2. **String Analysis** — Extracted string constants from DEX files to find TP protocol commands, IP addresses, RTSP URLs, and AT commands
3. **Bytecode Decompilation** — Used [Androguard](https://github.com/androguard/androguard) to decompile Dalvik bytecode for critical classes:
   - `TopCameraCore.setExtConfig` — Revealed actual wire format for ExtConfig (LED/OSD/Thermal)
   - `C20Camera.setBrightness` — Confirmed brightness byte position and response parsing
   - `C20Gimbal.toggleLED` — Found AT command path for LED control
   - `CommonPayload.setLed` — Traced full LED control flow through ExtConfig
   - `LEDButtonHandler` — Mapped button actions to LED states

## Protocol Overview

### Network

| Endpoint | Protocol | Port | Function |
|----------|----------|------|----------|
| Camera → GCS | RTSP | 554 | Main video stream (HD) |
| Camera → GCS | RTSP | 555 | Third video stream |
| GCS → Camera | UDP | 9002 | Command pipeline |
| GCS → Camera | TCP | 555 | Command + response |

Default IPs: Camera `192.168.144.108`, GCS `192.168.144.100`

### TP Protocol Format

```
#TP[Unit][Size][Operation][Command][Parameters]

Units:       UD = Camera/Device
             UG = Gimbal
             UM = Module

Operations:  2r = Read (2 byte param)
             2w = Write (2 byte param)
             4w = Write (4 byte param)
             6w = Write (6 byte param)
             Bw = Write (11 byte param)
```

### Key Commands

**Camera (#TPUD)**
| Command | Description |
|---------|-------------|
| `#TPUD2wCAP01` | Capture photo |
| `#TPUD2wREC01` | Start recording |
| `#TPUD2wREC00` | Stop recording |
| `#TPUD2wDZM0A` | Zoom in |
| `#TPUD2wDZM0B` | Zoom out |
| `#TPUD2rVER00` | Get firmware version |
| `#TPUD2rEXT00` | Read ExtConfig (LED state) |

**Gimbal (#TPUG)**
| Command | Description |
|---------|-------------|
| `#TPUG2wPTZ00` | Stop |
| `#TPUG2wPTZ01-08` | 8-direction movement |
| `#TPUG2wPTZ09` | Center |
| `#TPUG2wPTZ10` | Look down (nadir) |
| `#TPUG2wPTZ11` | Look forward |
| `#TPUG2wPTZ12-14` | Follow / Lock / FPV mode |
| `#TPUG6wGAY` + 6 byte | Go to yaw angle |
| `#TPUG6wGAP` + 6 byte | Go to pitch angle |

**Spotlight / LED (Bytecode Verified)**
| Command | Description |
|---------|-------------|
| `#tpUD4wEXT0001` | LED ON (calThermal=0, osd=0, led=1) |
| `#tpUD4wEXT0000` | LED OFF |
| `#tpUD4wEXT0011` | LED ON + OSD ON |
| `AT+LED -t1\r\n` | LED ON (AT command path) |
| `AT+LED -t0\r\n` | LED OFF (AT command path) |

### ExtConfig Wire Format (Bytecode Verified)

```
Kotlin data class: ExtConfig(led: Boolean, osd: Boolean, calibrationThermal: Boolean)

Wire format:  #tpUD4wEXT0 [calibrationThermal] [osd] [led]
Values:       ASCII "0" or "1" (NOT hex bytes)

IMPORTANT: Wire order is REVERSED from constructor order!
  Constructor:  (led, osd, calibrationThermal)
  Wire:         [calibrationThermal] [osd] [led]
```

This was discovered through Androguard bytecode analysis of `TopCameraCore.setExtConfig` — the decompiled Dalvik instructions showed the string concatenation order explicitly.

## Installation

```bash
# No external dependencies for basic control
git clone https://github.com/YOUR_USERNAME/skydroid-c20-controller.git
cd skydroid-c20-controller

# Optional: OpenCV for video capture
pip install opencv-python
```

## Quick Start

```python
from skydroid_c20_controller import SkydroidC20Controller

# Connect and control
with SkydroidC20Controller() as ctrl:
    # Camera
    ctrl.take_photo()
    ctrl.start_recording()
    ctrl.zoom_in()
    
    # Gimbal
    ctrl.gimbal_center()
    ctrl.gimbal_move("left", duration=1.5)
    ctrl.gimbal_look_down()
    ctrl.gimbal_goto_yaw(45.0)
    
    # Spotlight (bytecode verified)
    ctrl.spotlight_on()       # #tpUD4wEXT0001
    ctrl.spotlight_off()      # #tpUD4wEXT0000
    ctrl.spotlight_set(led_on=True, osd=True)
    
    # Brightness
    ctrl.set_brightness(128)
```

## Physical Setup

```
[Computer] ---ethernet---> [C20 Camera]
  192.168.144.100              192.168.144.108
  Subnet: 255.255.255.0       Power: Own power input
```

1. Power the C20 (dedicated power input, no air unit required)
2. Connect Ethernet cable directly to computer
3. Set computer IP: `192.168.144.100`, Subnet: `255.255.255.0`
4. `ping 192.168.144.108`
5. Run commands

## CLI Usage

```bash
python skydroid_c20_controller.py info          # Print protocol reference
python skydroid_c20_controller.py control       # Basic control demo
python skydroid_c20_controller.py spotlight     # Spotlight control demo
python skydroid_c20_controller.py sweep         # Gimbal sweep demo
python skydroid_c20_controller.py surveillance  # Surveillance scan demo
python skydroid_c20_controller.py stream        # Video stream (requires OpenCV)
```

## RTSP Video Streams

```
Main (HD):  rtsp://192.168.144.108:554/stream=0
Sub (SD):   rtsp://192.168.144.108:554/stream=1
Third:      rtsp://192.168.144.108:555/stream=2

# Quick test with ffplay
ffplay -fflags nobuffer rtsp://192.168.144.108:554/stream=0
```

## Architecture

```
┌──────────────────────────────────────────────┐
│  Application Layer                           │
│  (Python script / React GUI / Custom app)    │
│                     │                        │
├─────────────────────┼────────────────────────┤
│  skydroid_c20_controller.py                  │
│  - UDP socket → 192.168.144.108:9002         │
│  - TCP socket → 192.168.144.108:555          │
│  - TP protocol encode/decode                 │
│  - Camera, Gimbal, Spotlight methods         │
│                     │ UDP/TCP                │
└─────────────────────┼────────────────────────┘
                      ▼
             ┌─────────────────┐
             │  SKYDROID C20   │
             │  192.168.144.108│
             └─────────────────┘
```

## Testing Status

| Feature | Status | Notes |
|---------|--------|-------|
| TP protocol format | ✅ Verified | From DEX string analysis |
| ExtConfig byte order | ✅ Verified | Androguard bytecode decompilation |
| Brightness byte position | ✅ Verified | Bytecode analysis of setBrightness |
| AT LED commands | ✅ Verified | Bytecode analysis of toggleLED |
| Physical camera test | ❌ Pending | Requires hardware |
| RTSP streaming | ❌ Pending | Requires hardware |

## Contributing

Physical testing results are welcome! If you have a Skydroid C20, please test and report:
1. Which commands work as documented
2. Response format from read commands
3. Any undocumented behavior

You can support with your stars ^^

