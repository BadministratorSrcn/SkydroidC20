#!/usr/bin/env python3
"""
Skydroid C20 Camera Control Library
====================================
Protocol information extracted via reverse engineering of SkydroidCameraFPV APK.
Bytecode analysis performed with Androguard for protocol verification.

Protocol: Skydroid TP (Transport Protocol)
Communication: TCP socket + UDP 9002 (command pipeline)
Video: RTSP stream

Source: DEX bytecode analysis (classes.dex, classes2.dex, classes3.dex)
Verification: Androguard decompilation of TopCameraCore.setExtConfig,
              C20Camera.setBrightness, C20Gimbal.toggleLED bytecode
"""

import socket
import struct
import time
import threading
import subprocess
from enum import IntEnum, Enum
from dataclasses import dataclass
from typing import Optional, Callable


# ============================================================================
# NETWORK CONFIGURATION
# ============================================================================

class SkydroidConfig:
    """Skydroid C20 default network configuration (extracted from APK)"""
    
    # Camera default IP addresses
    CAMERA_IP = "192.168.144.108"       # Primary camera IP
    GCS_IP = "192.168.144.100"          # Ground control station IP
    CAMERA_IP_ALT1 = "192.168.144.10"   # Alternative IPs
    CAMERA_IP_ALT2 = "192.168.144.11"
    CAMERA_IP_ALT3 = "192.168.144.101"
    CAMERA_IP_ALT4 = "192.168.144.102"
    CAMERA_IP_ALT5 = "192.168.144.66"
    
    # RTSP Video Stream URLs
    RTSP_MAIN = "rtsp://192.168.144.108:554/stream=0"    # Main stream (high resolution)
    RTSP_SUB = "rtsp://192.168.144.108:554/stream=1"     # Sub stream (low resolution)
    RTSP_THIRD = "rtsp://192.168.144.108:555/stream=2"   # Third stream
    RTSP_ALT = "rtsp://192.168.144.108:554/main"         # Alternative main stream
    
    # Port numbers
    RTSP_PORT = 554
    RTSP_PORT_ALT = 555
    UDP_COMMAND_PORT = 9002   # Command pipeline port
    TCP_COMMAND_PORT = 555    # TCP command port
    
    # Timeout values (seconds)
    TCP_TIMEOUT = 5
    UDP_TIMEOUT = 3
    PING_INTERVAL = 2


# ============================================================================
# SKYDROID TP PROTOCOL COMMANDS
# ============================================================================
# Format: #TP[Unit][Size][r/w][Command][Parameters]
#
# Unit Codes:
#   UD = Camera/Device
#   UG = Gimbal
#   UM = Module
#
# Operation Codes:
#   2r = Read (2 byte parameter)
#   2w = Write (2 byte parameter)
#   4w = Write (4 byte parameter)
#   6w = Write (6 byte parameter)
#   Bw = Write (11 byte parameter)
#   Cw = Write (12 byte parameter)
#   Fw = Write (15 byte parameter)


class CameraCommand:
    """Camera (Device) commands - #TPUD prefix"""
    
    # === READ COMMANDS ===
    GET_VERSION      = "#TPUD2rVER00"     # Read firmware version
    GET_VERSION_EXT  = "#TPUD2rVER0051"   # Read extended version
    GET_VIDEO        = "#TPUD2rVID00"     # Read video settings
    GET_IMAGE        = "#TPUD2rIMG00"     # Read image settings
    GET_RECORD       = "#TPUD2rREC00"     # Read recording status
    GET_ZOOM         = "#TPUD2rDZM00"     # Read digital zoom level
    GET_IP           = "#TPUD2rIPV00"     # Read IP configuration
    GET_SD_CARD      = "#TPUD2rSDC01"     # Read SD card status
    GET_MODE         = "#TPUD2rMOD00"     # Read operating mode
    GET_GATEWAY      = "#TPUD2rGTW00"     # Read gateway
    GET_IMAGE_QUAL   = "#TPUD2rIQE00"     # Read image quality
    GET_SLR          = "#TPUD2rSLR00"     # Read SLR settings
    GET_EXT_CONFIG   = "#TPUD2rEXT00"     # Read extended configuration
    GET_VIDEO_OUT    = "#TPUD2rVOM00"     # Read video output mode
    
    # AI Tracking read commands
    GET_AI_TARGET    = "#TPUD2rTAR00"     # Read AI target
    GET_AI_STATUS    = "#TPUD2rTAS00"     # Read AI tracking status
    GET_AI_DISTANCE  = "#TPUD2rTDI00"     # Read AI target distance
    GET_AI_GIMBAL    = "#TPUD2rTGM00"     # Read AI gimbal mode
    GET_AI_INFO_B    = "#TPUD2rTIB00"     # Read AI info B
    GET_AI_INFO_C    = "#TPUD2rTIC00"     # Read AI info C
    GET_AI_SMART     = "#TPUD2rTSM00"     # Read AI smart mode
    GET_AI_TRACK     = "#TPUD2rTTR00"     # Read AI tracking info
    
    # === WRITE COMMANDS ===
    TAKE_PHOTO       = "#TPUD2wCAP01"     # Capture photo
    START_RECORD     = "#TPUD2wREC01"     # Start video recording
    STOP_RECORD      = "#TPUD2wREC00"     # Stop video recording
    RECORD_MODE      = "#TPUD2wREC0A"     # Set recording mode
    ZOOM_IN          = "#TPUD2wDZM0A"     # Digital zoom in
    ZOOM_OUT         = "#TPUD2wDZM0B"     # Digital zoom out
    RESET            = "#TPUD2wRST00"     # Reset camera
    FACTORY_RESET    = "#TPUD2wRTF01"     # Factory reset
    
    # Variable parameter write commands
    SET_VIDEO        = "#TPUD2wVID0"      # Write video settings + param
    SET_IMAGE        = "#TPUD2wIMG"       # Write image settings + param
    SET_ZOOM         = "#TPUD2wDZM"       # Write zoom level + param
    SET_AI_TARGET    = "#TPUD2wTAR"       # Set AI target
    SET_AI_STATUS    = "#TPUD2wTAS"       # Set AI tracking status
    SET_AI_DISTANCE  = "#TPUD2wTDI"       # Set AI distance
    SET_AI_GIMBAL    = "#TPUD2wTGM"       # Set AI gimbal
    SET_AI_INFO_B    = "#TPUD2wTIB"       # Set AI info B
    SET_AI_INFO_C    = "#TPUD2wTIC"       # Set AI info C
    SET_AI_SMART     = "#TPUD2wTSM"       # Set AI smart mode
    SET_AI_TRACK     = "#TPUD2wTTR"       # Set AI tracking
    
    # Large write commands
    SET_IMAGE_QUAL_B = "#TPUDBwIQE"       # Image quality (11 byte)
    SET_VIDEO_OUT_B  = "#TPUDBwVOM"       # Video output mode (11 byte)
    SET_GATEWAY_C    = "#TPUDCwGTW"       # Set gateway (12 byte)
    SET_IMAGE_QUAL_C = "#TPUDCwIQE"       # Image quality (12 byte)
    SET_TIME_F       = "#TPUDFwTIM"       # Set time (15 byte)
    SET_EXT_CONFIG   = "#tpUD4wEXT0"      # Extended configuration (4 byte)
    
    # === SPOTLIGHT / LED COMMANDS ===
    #
    # ANDROGUARD DECOMPILE RESULT (TopCameraCore.setExtConfig bytecode):
    # ==================================================================
    # Actual byte order (proven from bytecode):
    #   "#tpUD4wEXT0" + [calibrationThermal] + [osd] + [led]
    #
    # Values are ASCII "0" or "1" (NOT hex bytes!)
    #
    # ExtConfig Kotlin data class fields:
    #   - led: Boolean              (LED/Spotlight on/off)
    #   - osd: Boolean              (OSD display on/off)
    #   - calibrationThermal: Boolean (Thermal calibration)
    #
    # LED ON:   "#tpUD4wEXT0001"  (calThermal=0, osd=0, led=1)
    # LED OFF:  "#tpUD4wEXT0000"  (calThermal=0, osd=0, led=0)
    #
    # C20Gimbal.toggleLED alternative path: AT command
    #   "AT+LED -t1\r\n" (LED on)
    #   "AT+LED -t0\r\n" (LED off)
    # ==================================================================
    
    # AT+LED Commands (via C20Gimbal sendCMDData)
    AT_LED_ENABLE    = "AT+LED -e1"       # Enable LED/Spotlight
    AT_LED_DISABLE   = "AT+LED -e0"       # Disable LED/Spotlight
    AT_LED_TYPE_ON   = "AT+LED -t1"       # LED on (used by C20Gimbal.toggleLED)
    AT_LED_TYPE_OFF  = "AT+LED -t0"       # LED off
    AT_LED_QUERY     = "AT+LED -?"        # Query LED status


class GimbalCommand:
    """Gimbal commands - #TPUG prefix"""
    
    # === PTZ CONTROL (Pan-Tilt-Zoom) ===
    PTZ_STOP           = "#TPUG2wPTZ00"   # Stop gimbal
    PTZ_UP             = "#TPUG2wPTZ01"   # Tilt up
    PTZ_DOWN           = "#TPUG2wPTZ02"   # Tilt down
    PTZ_LEFT           = "#TPUG2wPTZ03"   # Pan left
    PTZ_RIGHT          = "#TPUG2wPTZ04"   # Pan right
    PTZ_UP_LEFT        = "#TPUG2wPTZ05"   # Up-left diagonal
    PTZ_UP_RIGHT       = "#TPUG2wPTZ06"   # Up-right diagonal
    PTZ_DOWN_LEFT      = "#TPUG2wPTZ07"   # Down-left diagonal
    PTZ_DOWN_RIGHT     = "#TPUG2wPTZ08"   # Down-right diagonal
    PTZ_CENTER         = "#TPUG2wPTZ09"   # Return to center
    PTZ_ZOOM_IN        = "#TPUG2wPTZ0A"   # Zoom in
    PTZ_ZOOM_OUT       = "#TPUG2wPTZ0B"   # Zoom out
    PTZ_FOCUS_NEAR     = "#TPUG2wPTZ0C"   # Focus near
    PTZ_FOCUS_FAR      = "#TPUG2wPTZ0D"   # Focus far
    PTZ_IRIS_OPEN      = "#TPUG2wPTZ0E"   # Open iris
    PTZ_IRIS_CLOSE     = "#TPUG2wPTZ0F"   # Close iris
    PTZ_LOOK_DOWN      = "#TPUG2wPTZ10"   # Look down (90°)
    PTZ_LOOK_FORWARD   = "#TPUG2wPTZ11"   # Look forward (0°)
    PTZ_FOLLOW_MODE    = "#TPUG2wPTZ12"   # Follow mode
    PTZ_LOCK_MODE      = "#TPUG2wPTZ13"   # Lock mode
    PTZ_FPV_MODE       = "#TPUG2wPTZ14"   # FPV mode
    
    # === GIMBAL SPEED SETTINGS ===
    SET_PITCH_SPEED    = "#TPUG2wGSP"     # Set pitch speed + param
    SET_PITCH_SPEED_HI = "#TPUG2wGSP10"   # Pitch speed high (0x10)
    SET_PITCH_SPEED_LO = "#TPUG2wGSPF0"   # Pitch speed low (0xF0)
    SET_YAW_SPEED      = "#TPUG2wGSY"     # Set yaw speed + param
    SET_YAW_SPEED_HI   = "#TPUG2wGSY10"   # Yaw speed high (0x10)
    SET_YAW_SPEED_LO   = "#TPUG2wGSYF0"   # Yaw speed low (0xF0)
    
    # === GIMBAL AUTO ANGLE ===
    AUTO_ANGLE_OFF     = "#TPUG2wGAA00"   # Auto angle off
    AUTO_ANGLE_ON      = "#TPUG2wGAA01"   # Auto angle on
    
    # === GIMBAL ANGLE CONTROL (6 byte parameter) ===
    GOTO_PITCH         = "#TPUG6wGAP"     # Go to pitch angle + 6 byte
    GOTO_ROLL          = "#TPUG6wGAR"     # Go to roll angle + 6 byte
    GOTO_YAW           = "#TPUG6wGAY"     # Go to yaw angle + 6 byte
    
    # === GIMBAL SMOOTH MODE (4 byte parameter) ===
    SET_SMOOTH_MODE    = "#TPUG4wGSM"     # Smooth motion mode
    
    # === GIMBAL ASSEMBLY MODE (12 byte parameter) ===
    SET_ASSEMBLY_MODE  = "#TPUGCwGAM"     # Set assembly mode


class ModuleCommand:
    """Module commands - #TPUM prefix"""
    
    FCC_MODE_0 = "#TPUM2wFCC00"   # FCC mode 0 (power level)
    FCC_MODE_1 = "#TPUM2wFCC01"   # FCC mode 1
    FCC_MODE_2 = "#TPUM2wFCC02"   # FCC mode 2
    ZOOM_CTRL_0 = "#TPUM2wZMC00"  # Zoom control mode 0
    ZOOM_CTRL_1 = "#TPUM2wZMC01"  # Zoom control mode 1
    ZOOM_CTRL_2 = "#TPUM2wZMC02"  # Zoom control mode 2


# ============================================================================
# C20 CAMERA FEATURES
# ============================================================================

class C20Resolution(Enum):
    """C20 resolution options"""
    RES_1080P = "C20_1080P"


class C20DayNightMode(Enum):
    """Day/Night mode"""
    DAY = 0
    NIGHT = 1
    AUTO = 2


class C20FlipMode(Enum):
    """Image flip mode"""
    NORMAL = 0
    HORIZONTAL = 1
    VERTICAL = 2
    BOTH = 3


class GimbalMoveMode(Enum):
    """Gimbal movement mode"""
    FOLLOW = "follow"       # Follow drone heading
    LOCK = "lock"           # Lock angle
    FPV = "fpv"             # FPV mode


class CameraType(Enum):
    """Camera type"""
    GIMBAL_CAMERA = "GIMBAL_CAMERA"   # Gimbal + Camera
    ONLY_CAMERA = "ONLY_CAMERA"       # Camera only
    ONLY_GIMBAL = "ONLY_GIMBAL"       # Gimbal only


# ============================================================================
# MAIN CONTROLLER CLASS
# ============================================================================

class SkydroidC20Controller:
    """
    Skydroid C20 Camera Controller
    
    Usage:
        controller = SkydroidC20Controller()
        controller.connect()
        controller.take_photo()
        controller.gimbal_up()
        controller.disconnect()
    
    Context manager:
        with SkydroidC20Controller() as ctrl:
            ctrl.take_photo()
            ctrl.spotlight_on()
    """
    
    def __init__(self, camera_ip: str = None, 
                 command_port: int = None,
                 udp_port: int = None):
        self.camera_ip = camera_ip or SkydroidConfig.CAMERA_IP
        self.command_port = command_port or SkydroidConfig.TCP_COMMAND_PORT
        self.udp_port = udp_port or SkydroidConfig.UDP_COMMAND_PORT
        
        self._tcp_socket: Optional[socket.socket] = None
        self._udp_socket: Optional[socket.socket] = None
        self._connected = False
        self._ping_thread: Optional[threading.Thread] = None
        self._running = False
        self._callback: Optional[Callable] = None
        self._recv_thread: Optional[threading.Thread] = None
    
    # ------------------------------------------------------------------
    # CONNECTION MANAGEMENT
    # ------------------------------------------------------------------
    
    def connect(self, use_tcp: bool = True, use_udp: bool = True) -> bool:
        """
        Connect to camera.
        
        Args:
            use_tcp: Use TCP connection (command sending)
            use_udp: Use UDP connection (fast commands)
        
        Returns:
            True if connection successful
        """
        try:
            if use_tcp:
                self._tcp_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                self._tcp_socket.settimeout(SkydroidConfig.TCP_TIMEOUT)
                self._tcp_socket.connect((self.camera_ip, self.command_port))
                print(f"[TCP] Connected to {self.camera_ip}:{self.command_port}")
            
            if use_udp:
                self._udp_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                self._udp_socket.settimeout(SkydroidConfig.UDP_TIMEOUT)
                print(f"[UDP] Ready at {self.camera_ip}:{self.udp_port}")
            
            self._connected = True
            self._running = True
            
            # Start ping thread (keep connection alive)
            self._ping_thread = threading.Thread(target=self._ping_loop, daemon=True)
            self._ping_thread.start()
            
            # Response listener thread
            if use_tcp:
                self._recv_thread = threading.Thread(target=self._receive_loop, daemon=True)
                self._recv_thread.start()
            
            return True
            
        except Exception as e:
            print(f"[ERROR] Connection failed: {e}")
            return False
    
    def disconnect(self):
        """Close connection"""
        self._running = False
        self._connected = False
        
        if self._tcp_socket:
            try:
                self._tcp_socket.close()
            except:
                pass
            self._tcp_socket = None
        
        if self._udp_socket:
            try:
                self._udp_socket.close()
            except:
                pass
            self._udp_socket = None
        
        print("[LINK] Disconnected")
    
    def set_response_callback(self, callback: Callable):
        """Set response callback handler"""
        self._callback = callback
    
    # ------------------------------------------------------------------
    # COMMAND SENDING
    # ------------------------------------------------------------------
    
    def _send_command(self, command: str, via_udp: bool = False) -> bool:
        """
        Send raw TP protocol command.
        
        Commands are sent as ASCII strings.
        Example: "#TPUD2wCAP01" -> capture photo
        """
        if not self._connected:
            print("[ERROR] Not connected!")
            return False
        
        try:
            cmd_bytes = command.encode('ascii')
            
            if via_udp and self._udp_socket:
                self._udp_socket.sendto(cmd_bytes, (self.camera_ip, self.udp_port))
                print(f"[UDP TX] {command}")
            elif self._tcp_socket:
                self._tcp_socket.send(cmd_bytes)
                print(f"[TCP TX] {command}")
            else:
                print("[ERROR] No suitable socket!")
                return False
            
            return True
            
        except Exception as e:
            print(f"[ERROR] Send failed: {e}")
            return False
    
    def send_raw(self, hex_command: str, via_udp: bool = False) -> bool:
        """
        Send raw command string.
        
        Args:
            hex_command: Command string (e.g. "TPUD2wCAP01")
            via_udp: Send via UDP (default TCP)
        """
        if not hex_command.startswith("#"):
            hex_command = "#" + hex_command
        return self._send_command(hex_command, via_udp)
    
    # ------------------------------------------------------------------
    # CAMERA CONTROL
    # ------------------------------------------------------------------
    
    def take_photo(self) -> bool:
        """Capture photo"""
        print("[CAMERA] Capturing photo...")
        return self._send_command(CameraCommand.TAKE_PHOTO)
    
    def start_recording(self) -> bool:
        """Start video recording"""
        print("[CAMERA] Starting recording...")
        return self._send_command(CameraCommand.START_RECORD)
    
    def stop_recording(self) -> bool:
        """Stop video recording"""
        print("[CAMERA] Stopping recording...")
        return self._send_command(CameraCommand.STOP_RECORD)
    
    def zoom_in(self) -> bool:
        """Digital zoom in"""
        return self._send_command(CameraCommand.ZOOM_IN)
    
    def zoom_out(self) -> bool:
        """Digital zoom out"""
        return self._send_command(CameraCommand.ZOOM_OUT)
    
    def get_version(self) -> bool:
        """Query firmware version"""
        return self._send_command(CameraCommand.GET_VERSION)
    
    def get_video_config(self) -> bool:
        """Query video configuration"""
        return self._send_command(CameraCommand.GET_VIDEO)
    
    def get_image_config(self) -> bool:
        """Query image configuration"""
        return self._send_command(CameraCommand.GET_IMAGE)
    
    def get_sd_card_status(self) -> bool:
        """Query SD card status"""
        return self._send_command(CameraCommand.GET_SD_CARD)
    
    def get_recording_status(self) -> bool:
        """Query recording status"""
        return self._send_command(CameraCommand.GET_RECORD)
    
    def get_zoom_level(self) -> bool:
        """Query zoom level"""
        return self._send_command(CameraCommand.GET_ZOOM)
    
    def reset_camera(self) -> bool:
        """Reset camera"""
        print("[CAMERA] Resetting...")
        return self._send_command(CameraCommand.RESET)
    
    def factory_reset(self) -> bool:
        """Factory reset"""
        print("[CAMERA] Factory reset...")
        return self._send_command(CameraCommand.FACTORY_RESET)
    
    # ------------------------------------------------------------------
    # GIMBAL CONTROL
    # ------------------------------------------------------------------
    
    def gimbal_stop(self) -> bool:
        """Stop gimbal movement"""
        return self._send_command(GimbalCommand.PTZ_STOP, via_udp=True)
    
    def gimbal_up(self) -> bool:
        """Tilt gimbal up"""
        return self._send_command(GimbalCommand.PTZ_UP, via_udp=True)
    
    def gimbal_down(self) -> bool:
        """Tilt gimbal down"""
        return self._send_command(GimbalCommand.PTZ_DOWN, via_udp=True)
    
    def gimbal_left(self) -> bool:
        """Pan gimbal left"""
        return self._send_command(GimbalCommand.PTZ_LEFT, via_udp=True)
    
    def gimbal_right(self) -> bool:
        """Pan gimbal right"""
        return self._send_command(GimbalCommand.PTZ_RIGHT, via_udp=True)
    
    def gimbal_up_left(self) -> bool:
        """Gimbal up-left diagonal"""
        return self._send_command(GimbalCommand.PTZ_UP_LEFT, via_udp=True)
    
    def gimbal_up_right(self) -> bool:
        """Gimbal up-right diagonal"""
        return self._send_command(GimbalCommand.PTZ_UP_RIGHT, via_udp=True)
    
    def gimbal_down_left(self) -> bool:
        """Gimbal down-left diagonal"""
        return self._send_command(GimbalCommand.PTZ_DOWN_LEFT, via_udp=True)
    
    def gimbal_down_right(self) -> bool:
        """Gimbal down-right diagonal"""
        return self._send_command(GimbalCommand.PTZ_DOWN_RIGHT, via_udp=True)
    
    def gimbal_center(self) -> bool:
        """Return gimbal to center position"""
        print("[GIMBAL] Centering...")
        return self._send_command(GimbalCommand.PTZ_CENTER, via_udp=True)
    
    def gimbal_look_down(self) -> bool:
        """Gimbal look straight down (90°)"""
        return self._send_command(GimbalCommand.PTZ_LOOK_DOWN, via_udp=True)
    
    def gimbal_look_forward(self) -> bool:
        """Gimbal look forward (0°)"""
        return self._send_command(GimbalCommand.PTZ_LOOK_FORWARD, via_udp=True)
    
    def gimbal_follow_mode(self) -> bool:
        """Switch to follow mode"""
        print("[GIMBAL] Follow mode active")
        return self._send_command(GimbalCommand.PTZ_FOLLOW_MODE, via_udp=True)
    
    def gimbal_lock_mode(self) -> bool:
        """Switch to lock mode"""
        print("[GIMBAL] Lock mode active")
        return self._send_command(GimbalCommand.PTZ_LOCK_MODE, via_udp=True)
    
    def gimbal_fpv_mode(self) -> bool:
        """Switch to FPV mode"""
        print("[GIMBAL] FPV mode active")
        return self._send_command(GimbalCommand.PTZ_FPV_MODE, via_udp=True)
    
    def gimbal_goto_yaw(self, angle_deg: float) -> bool:
        """
        Go to specific yaw angle.
        
        Args:
            angle_deg: Target angle (degrees, -180 to +180)
        """
        angle_hex = self._angle_to_hex(angle_deg)
        cmd = f"#TPUG6wGAY{angle_hex}"
        return self._send_command(cmd, via_udp=True)
    
    def gimbal_goto_pitch(self, angle_deg: float) -> bool:
        """
        Go to specific pitch angle.
        
        Args:
            angle_deg: Target angle (degrees, -90 to +30)
        """
        angle_hex = self._angle_to_hex(angle_deg)
        cmd = f"#TPUG6wGAP{angle_hex}"
        return self._send_command(cmd, via_udp=True)
    
    def gimbal_set_pitch_speed(self, speed: int) -> bool:
        """
        Set gimbal pitch speed.
        
        Args:
            speed: Speed value (0x00-0xFF, low=slow, high=fast)
        """
        speed_hex = f"{speed:02X}"
        cmd = f"#TPUG2wGSP{speed_hex}"
        return self._send_command(cmd)
    
    def gimbal_set_yaw_speed(self, speed: int) -> bool:
        """
        Set gimbal yaw speed.
        
        Args:
            speed: Speed value (0x00-0xFF)
        """
        speed_hex = f"{speed:02X}"
        cmd = f"#TPUG2wGSY{speed_hex}"
        return self._send_command(cmd)
    
    def gimbal_auto_angle(self, enable: bool = True) -> bool:
        """Enable/disable gimbal auto angle mode"""
        if enable:
            return self._send_command(GimbalCommand.AUTO_ANGLE_ON)
        else:
            return self._send_command(GimbalCommand.AUTO_ANGLE_OFF)
    
    # ------------------------------------------------------------------
    # SPOTLIGHT / LED CONTROL
    # ------------------------------------------------------------------
    # Protocol verified via Androguard bytecode analysis:
    #
    # PATH 1 - TP Protocol (CommonPayload.setLed -> TopCameraCore.setExtConfig):
    #   Command: "#tpUD4wEXT0" + [calibrationThermal] + [osd] + [led]
    #   Values: ASCII "0" or "1" (NOT hex!)
    #   Example: "#tpUD4wEXT0001" = LED on (calThermal=0, osd=0, led=1)
    #
    # PATH 2 - AT Command (C20Gimbal.toggleLED):
    #   "AT+LED -t1\r\n" = LED on
    #   "AT+LED -t0\r\n" = LED off
    #   Sent via sendCMDData() (serial-like channel)
    #
    # setLed(onOrOff) flow:
    #   1) Read current ExtConfig (getExtConfig)
    #   2) Create new ExtConfig(led=onOrOff, osd=currentOsd, calThermal=false)
    #   3) Send via setExtConfig
    # ------------------------------------------------------------------
    
    def spotlight_on(self) -> bool:
        """
        Turn spotlight/LED on.
        Bytecode verified: #tpUD4wEXT0 + [calThermal=0][osd=0][led=1]
        """
        cmd = CameraCommand.SET_EXT_CONFIG + "001"
        return self._send_command(cmd)
    
    def spotlight_off(self) -> bool:
        """
        Turn spotlight/LED off.
        Bytecode verified: #tpUD4wEXT0 + [calThermal=0][osd=0][led=0]
        """
        cmd = CameraCommand.SET_EXT_CONFIG + "000"
        return self._send_command(cmd)
    
    def spotlight_toggle(self) -> bool:
        """
        Toggle spotlight state.
        Mimics APK flow: CommonPayload$ledButtonHandler$1$onLedOnOrOff
        1) Read current state via getLed()
        2) Send opposite via setLed()
        Note: Without callback mechanism, sends ON as default.
        """
        self._send_command(CameraCommand.GET_EXT_CONFIG)
        return self._send_command(CameraCommand.SET_EXT_CONFIG + "001")
    
    def spotlight_set(self, led_on: bool, osd: bool = False, cal_thermal: bool = False) -> bool:
        """
        Set full ExtConfig parameters.
        
        Args:
            led_on: True = LED on, False = LED off
            osd: True = OSD on, False = OSD off
            cal_thermal: True = Thermal calibration on, False = off
        
        Bytecode verified: #tpUD4wEXT0 + [calThermal] + [osd] + [led]
        Values are ASCII "0"/"1"
        """
        cal_char = "1" if cal_thermal else "0"
        osd_char = "1" if osd else "0"
        led_char = "1" if led_on else "0"
        cmd = CameraCommand.SET_EXT_CONFIG + cal_char + osd_char + led_char
        return self._send_command(cmd)
    
    def get_ext_config(self) -> bool:
        """
        Read extended configuration (LED, OSD, CalibrationThermal).
        Response returns via callback as ExtConfig.
        """
        return self._send_command(CameraCommand.GET_EXT_CONFIG)
    
    def set_brightness(self, value: int) -> bool:
        """
        Set camera image brightness.
        
        Bytecode verified (C20Camera$setBrightness$1.onSuccess):
          - Gets 47+ byte validData from response
          - Writes value to byte 0 (int-to-byte, aput-byte at index 0)
          - Sends with requestId_SetImage (17) and param (133)
        
        Args:
            value: Brightness value (0-255, as byte)
        """
        hex_val = format(value & 0xFF, '02X')
        cmd = CameraCommand.SET_IMAGE + hex_val
        return self._send_command(cmd)
    
    def get_brightness(self) -> bool:
        """
        Read camera image brightness setting.
        
        Bytecode verified (C20Camera$getBrightness$1.onSuccess):
          - Requires 47+ byte validData
          - Reads byte 0: data[0] & 0xFF -> brightness value
        """
        return self._send_command(CameraCommand.GET_IMAGE)
    
    def set_thermal_brightness(self, value: int) -> bool:
        """
        Set thermal camera brightness (IR mode).
        
        Args:
            value: Thermal brightness value (0-255)
        """
        hex_val = format(value & 0xFF, '02X')
        cmd = "#TPUD2wSLR" + hex_val
        return self._send_command(cmd)
    
    # ------------------------------------------------------------------
    # ADVANCED GIMBAL MOVEMENT
    # ------------------------------------------------------------------
    
    def gimbal_move(self, direction: str, duration: float = 0.5) -> bool:
        """
        Move gimbal in direction for specified duration.
        
        Args:
            direction: "up", "down", "left", "right", "center",
                       "up_left", "up_right", "down_left", "down_right"
            duration: Movement duration (seconds)
        """
        direction_map = {
            "up": self.gimbal_up,
            "down": self.gimbal_down,
            "left": self.gimbal_left,
            "right": self.gimbal_right,
            "up_left": self.gimbal_up_left,
            "up_right": self.gimbal_up_right,
            "down_left": self.gimbal_down_left,
            "down_right": self.gimbal_down_right,
            "center": self.gimbal_center,
        }
        
        move_func = direction_map.get(direction.lower())
        if not move_func:
            print(f"[ERROR] Invalid direction: {direction}")
            return False
        
        if direction == "center":
            return move_func()
        
        result = move_func()
        if result and duration > 0:
            time.sleep(duration)
            self.gimbal_stop()
        
        return result
    
    # ------------------------------------------------------------------
    # VIDEO STREAMING
    # ------------------------------------------------------------------
    
    @staticmethod
    def get_rtsp_url(stream: str = "main") -> str:
        """
        Get RTSP video stream URL.
        
        Args:
            stream: "main" (HD), "sub" (SD), "third", "alt"
        
        Returns:
            RTSP URL string
        """
        urls = {
            "main": SkydroidConfig.RTSP_MAIN,
            "sub": SkydroidConfig.RTSP_SUB,
            "third": SkydroidConfig.RTSP_THIRD,
            "alt": SkydroidConfig.RTSP_ALT,
        }
        return urls.get(stream, SkydroidConfig.RTSP_MAIN)
    
    @staticmethod
    def open_video_stream(stream: str = "main", player: str = "ffplay"):
        """
        Open video stream in external player.
        
        Args:
            stream: "main", "sub", "third"
            player: "ffplay", "vlc", "mpv"
        """
        url = SkydroidC20Controller.get_rtsp_url(stream)
        
        player_cmds = {
            "ffplay": ["ffplay", "-fflags", "nobuffer", "-flags", "low_delay", 
                       "-framedrop", "-strict", "experimental", url],
            "vlc": ["vlc", "--network-caching=100", url],
            "mpv": ["mpv", "--no-cache", "--untimed", "--no-demuxer-thread", url],
        }
        
        cmd = player_cmds.get(player, player_cmds["ffplay"])
        print(f"[VIDEO] Opening stream: {url}")
        
        try:
            subprocess.Popen(cmd)
        except FileNotFoundError:
            print(f"[ERROR] {player} not found! Please install it.")
    
    # ------------------------------------------------------------------
    # HELPER FUNCTIONS
    # ------------------------------------------------------------------
    
    @staticmethod
    def _angle_to_hex(angle_deg: float) -> str:
        """Convert angle to 6 byte hex string"""
        angle_val = int(angle_deg * 100)
        if angle_val < 0:
            angle_val = 0xFFFFFF + angle_val + 1
        hex_str = f"{angle_val:06X}"
        return hex_str
    
    def _ping_loop(self):
        """Keepalive ping loop"""
        while self._running:
            try:
                time.sleep(SkydroidConfig.PING_INTERVAL)
                if self._connected and self._tcp_socket:
                    self._tcp_socket.send(b"#TPT")
            except:
                pass
    
    def _receive_loop(self):
        """TCP response listener"""
        while self._running:
            try:
                if self._tcp_socket:
                    data = self._tcp_socket.recv(4096)
                    if data:
                        response = data.decode('ascii', errors='ignore')
                        print(f"[TCP RX] {response}")
                        if self._callback:
                            self._callback(response)
            except socket.timeout:
                continue
            except:
                break
    
    def __enter__(self):
        self.connect()
        return self
    
    def __exit__(self, *args):
        self.disconnect()


# ============================================================================
# OPENCV VIDEO CAPTURE (optional)
# ============================================================================

class C20VideoCapture:
    """
    OpenCV-based C20 video stream capture.
    
    Usage:
        cap = C20VideoCapture()
        cap.start()
        while True:
            frame = cap.get_frame()
            if frame is not None:
                cv2.imshow("C20", frame)
                if cv2.waitKey(1) == 27:
                    break
        cap.stop()
    """
    
    def __init__(self, stream: str = "main"):
        self.url = SkydroidC20Controller.get_rtsp_url(stream)
        self._cap = None
        self._frame = None
        self._running = False
        self._thread = None
    
    def start(self) -> bool:
        """Start video capture"""
        try:
            import cv2
            self._cap = cv2.VideoCapture(self.url)
            self._cap.set(cv2.CAP_PROP_BUFFERSIZE, 1)
            
            if not self._cap.isOpened():
                print(f"[ERROR] Failed to open RTSP stream: {self.url}")
                return False
            
            self._running = True
            self._thread = threading.Thread(target=self._capture_loop, daemon=True)
            self._thread.start()
            
            print(f"[VIDEO] Stream started: {self.url}")
            return True
            
        except ImportError:
            print("[ERROR] OpenCV not installed! pip install opencv-python")
            return False
    
    def stop(self):
        """Stop video capture"""
        self._running = False
        if self._cap:
            self._cap.release()
    
    def get_frame(self):
        """Get latest frame"""
        return self._frame
    
    def _capture_loop(self):
        """Background frame capture loop"""
        while self._running and self._cap.isOpened():
            ret, frame = self._cap.read()
            if ret:
                self._frame = frame


# ============================================================================
# USAGE EXAMPLES
# ============================================================================

def example_basic_control():
    """Basic camera and gimbal control example"""
    print("=" * 60)
    print("Skydroid C20 - Basic Control Example")
    print("=" * 60)
    
    controller = SkydroidC20Controller()
    
    if not controller.connect():
        print("Connection failed!")
        return
    
    try:
        controller.get_version()
        time.sleep(0.5)
        
        controller.take_photo()
        time.sleep(1)
        
        controller.gimbal_center()
        time.sleep(1)
        
        controller.gimbal_move("up", duration=1.0)
        controller.gimbal_move("right", duration=0.5)
        controller.gimbal_center()
        
        controller.start_recording()
        time.sleep(5)
        controller.stop_recording()
        
        controller.zoom_in()
        time.sleep(2)
        controller.zoom_out()
        
    finally:
        controller.disconnect()


def example_gimbal_sweep():
    """Gimbal sweep pattern example"""
    print("=" * 60)
    print("Skydroid C20 - Gimbal Sweep Example")
    print("=" * 60)
    
    with SkydroidC20Controller() as ctrl:
        ctrl.gimbal_center()
        time.sleep(2)
        
        for _ in range(3):
            ctrl.gimbal_move("left", duration=2.0)
            ctrl.gimbal_move("right", duration=4.0)
            ctrl.gimbal_move("left", duration=2.0)
        
        ctrl.gimbal_center()


def example_video_stream():
    """Video stream viewing example"""
    print("=" * 60)
    print("Skydroid C20 - Video Stream Example")
    print("=" * 60)
    
    print(f"\nRTSP Main:  {SkydroidConfig.RTSP_MAIN}")
    print(f"RTSP Sub:   {SkydroidConfig.RTSP_SUB}")
    print(f"RTSP Third: {SkydroidConfig.RTSP_THIRD}")
    
    try:
        import cv2
        cap = C20VideoCapture("main")
        if cap.start():
            print("Press ESC to exit...")
            while True:
                frame = cap.get_frame()
                if frame is not None:
                    cv2.imshow("Skydroid C20 - FPV", frame)
                if cv2.waitKey(1) == 27:
                    break
            cap.stop()
            cv2.destroyAllWindows()
    except ImportError:
        print("\nOpenCV not installed. Alternatives:")
        print(f"  ffplay -fflags nobuffer {SkydroidConfig.RTSP_MAIN}")
        print(f"  vlc --network-caching=100 {SkydroidConfig.RTSP_MAIN}")


def example_surveillance_mode():
    """Surveillance mode: Photo + gimbal scan"""
    print("=" * 60)
    print("Skydroid C20 - Surveillance Mode")
    print("=" * 60)
    
    with SkydroidC20Controller() as ctrl:
        ctrl.gimbal_center()
        time.sleep(1)
        
        positions = [
            ("forward", "look_forward"),
            ("left", "left"),
            ("right", "right"),
            ("down", "look_down"),
        ]
        
        for name, direction in positions:
            print(f"\n[SCAN] Position: {name}")
            
            if direction == "look_forward":
                ctrl.gimbal_look_forward()
            elif direction == "look_down":
                ctrl.gimbal_look_down()
            else:
                ctrl.gimbal_move(direction, duration=1.5)
            
            time.sleep(1)
            ctrl.take_photo()
            time.sleep(1)
        
        ctrl.gimbal_center()


def example_spotlight_control():
    """Spotlight/LED control example"""
    print("=" * 60)
    print("Skydroid C20 - Spotlight/LED Control")
    print("=" * 60)
    
    with SkydroidC20Controller() as ctrl:
        print("\n[LED] Reading ExtConfig (LED state)...")
        ctrl.get_ext_config()
        time.sleep(0.5)
        
        print("[LED] Spotlight ON...")
        ctrl.spotlight_on()
        time.sleep(2)
        
        print("[LED] Capturing photo with spotlight...")
        ctrl.take_photo()
        time.sleep(1)
        
        print("[LED] Gimbal looking down (spotlight targeting)...")
        ctrl.gimbal_look_down()
        time.sleep(2)
        
        print("[LED] LED + OSD ON...")
        ctrl.spotlight_set(led_on=True, osd=True)
        time.sleep(2)
        
        print("[LED] Spotlight OFF...")
        ctrl.spotlight_off()
        time.sleep(0.5)
        
        ctrl.gimbal_center()
        print("\n[LED] Control complete")


def print_protocol_reference():
    """Print protocol reference table"""
    print("=" * 70)
    print("SKYDROID C20 - TP PROTOCOL REFERENCE")
    print("=" * 70)
    
    print(f"""
NETWORK CONFIGURATION:
  Camera IP:        {SkydroidConfig.CAMERA_IP}
  GCS IP:           {SkydroidConfig.GCS_IP}
  RTSP Port:        {SkydroidConfig.RTSP_PORT}
  UDP Command Port: {SkydroidConfig.UDP_COMMAND_PORT}

VIDEO STREAM URLs:
  Main (HD):        {SkydroidConfig.RTSP_MAIN}
  Sub (SD):         {SkydroidConfig.RTSP_SUB}
  Third:            {SkydroidConfig.RTSP_THIRD}
  Alternative:      {SkydroidConfig.RTSP_ALT}

PROTOCOL FORMAT:
  #TP[Unit][Size][Operation][Command][Parameters]
  
  Units:      UD=Camera  UG=Gimbal  UM=Module
  Operations: 2r=Read  2w=Write  6w=Write(6b)  Bw=Write(11b)

CAMERA COMMANDS (#TPUD):
  Photo:            {CameraCommand.TAKE_PHOTO}
  Record Start:     {CameraCommand.START_RECORD}
  Record Stop:      {CameraCommand.STOP_RECORD}
  Zoom In:          {CameraCommand.ZOOM_IN}
  Zoom Out:         {CameraCommand.ZOOM_OUT}
  Get Version:      {CameraCommand.GET_VERSION}
  SD Card:          {CameraCommand.GET_SD_CARD}
  Reset:            {CameraCommand.RESET}

GIMBAL COMMANDS (#TPUG):
  Stop:             {GimbalCommand.PTZ_STOP}
  Up:               {GimbalCommand.PTZ_UP}
  Down:             {GimbalCommand.PTZ_DOWN}
  Left:             {GimbalCommand.PTZ_LEFT}
  Right:            {GimbalCommand.PTZ_RIGHT}
  Center:           {GimbalCommand.PTZ_CENTER}
  Look Down:        {GimbalCommand.PTZ_LOOK_DOWN}
  Look Forward:     {GimbalCommand.PTZ_LOOK_FORWARD}
  Follow Mode:      {GimbalCommand.PTZ_FOLLOW_MODE}
  Lock Mode:        {GimbalCommand.PTZ_LOCK_MODE}
  FPV Mode:         {GimbalCommand.PTZ_FPV_MODE}
  Goto Yaw:         {GimbalCommand.GOTO_YAW}+6byte
  Goto Pitch:       {GimbalCommand.GOTO_PITCH}+6byte

SPOTLIGHT / LED COMMANDS (Bytecode verified):
  Read LED State:   {CameraCommand.GET_EXT_CONFIG}
  LED On:           {CameraCommand.SET_EXT_CONFIG}001  (calThermal=0,osd=0,led=1)
  LED Off:          {CameraCommand.SET_EXT_CONFIG}000  (calThermal=0,osd=0,led=0)
  
  ExtConfig wire format: #tpUD4wEXT0[calibrationThermal][osd][led]
  Values: ASCII "0" or "1" (NOT hex!)
  
  AT Commands (C20Gimbal.toggleLED):
    LED On:           AT+LED -t1\\r\\n
    LED Off:          AT+LED -t0\\r\\n
    LED Enable:       {CameraCommand.AT_LED_ENABLE}
    LED Disable:      {CameraCommand.AT_LED_DISABLE}
    LED Query:        {CameraCommand.AT_LED_QUERY}
  
  ExtConfig Structure (Kotlin data class):
    constructor(led: Boolean, osd: Boolean, calibrationThermal: Boolean)
    Wire order: [calibrationThermal][osd][led]
""")


# ============================================================================
# ENTRY POINT
# ============================================================================

if __name__ == "__main__":
    import sys
    
    if len(sys.argv) > 1:
        cmd = sys.argv[1]
        if cmd == "info":
            print_protocol_reference()
        elif cmd == "stream":
            example_video_stream()
        elif cmd == "control":
            example_basic_control()
        elif cmd == "sweep":
            example_gimbal_sweep()
        elif cmd == "surveillance":
            example_surveillance_mode()
        elif cmd == "spotlight":
            example_spotlight_control()
        else:
            print(f"Unknown command: {cmd}")
            print("Usage: python skydroid_c20_controller.py [info|stream|control|sweep|surveillance|spotlight]")
    else:
        print_protocol_reference()
        print("\nUsage: python skydroid_c20_controller.py [info|stream|control|sweep|surveillance|spotlight]")
