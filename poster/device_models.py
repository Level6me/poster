"""Apple iPhone / iPad hardware identifier to human-readable model mapping."""
from __future__ import annotations

import re

APPLE_DEVICE_MODELS: dict[str, str] = {
    # iPhone (iOS 17+ and newer)
    "iPhone11,2": "iPhone XS",
    "iPhone11,4": "iPhone XS Max",
    "iPhone11,6": "iPhone XS Max",
    "iPhone11,8": "iPhone XR",
    "iPhone12,1": "iPhone 11",
    "iPhone12,3": "iPhone 11 Pro",
    "iPhone12,5": "iPhone 11 Pro Max",
    "iPhone12,8": "iPhone SE (2nd gen)",
    "iPhone13,1": "iPhone 12 mini",
    "iPhone13,2": "iPhone 12",
    "iPhone13,3": "iPhone 12 Pro",
    "iPhone13,4": "iPhone 12 Pro Max",
    "iPhone14,2": "iPhone 13 Pro",
    "iPhone14,3": "iPhone 13 Pro Max",
    "iPhone14,4": "iPhone 13 mini",
    "iPhone14,5": "iPhone 13",
    "iPhone14,6": "iPhone SE (3rd gen)",
    "iPhone14,7": "iPhone 14",
    "iPhone14,8": "iPhone 14 Plus",
    "iPhone15,2": "iPhone 14 Pro",
    "iPhone15,3": "iPhone 14 Pro Max",
    "iPhone15,4": "iPhone 15",
    "iPhone15,5": "iPhone 15 Plus",
    "iPhone16,1": "iPhone 15 Pro",
    "iPhone16,2": "iPhone 15 Pro Max",
    "iPhone17,1": "iPhone 16 Pro",
    "iPhone17,2": "iPhone 16 Pro Max",
    "iPhone17,3": "iPhone 16",
    "iPhone17,4": "iPhone 16 Plus",
    "iPhone17,5": "iPhone 16e",
    "iPhone18,1": "iPhone 17 Pro",
    "iPhone18,2": "iPhone 17 Pro Max",
    "iPhone18,3": "iPhone 17",
    "iPhone18,4": "iPhone Air",
    # iPad (iPadOS 17+ and newer)
    "iPad7,5": "iPad (6th gen)",
    "iPad7,6": "iPad (6th gen)",
    "iPad7,11": "iPad (7th gen)",
    "iPad7,12": "iPad (7th gen)",
    "iPad11,6": "iPad (8th gen)",
    "iPad11,7": "iPad (8th gen)",
    "iPad12,1": "iPad (9th gen)",
    "iPad12,2": "iPad (9th gen)",
    "iPad13,18": "iPad (10th gen)",
    "iPad13,19": "iPad (10th gen)",
    "iPad15,7": "iPad (A16)",
    "iPad15,8": "iPad (A16)",
    "iPad11,1": "iPad mini (5th gen)",
    "iPad11,2": "iPad mini (5th gen)",
    "iPad14,1": "iPad mini (6th gen)",
    "iPad14,2": "iPad mini (6th gen)",
    "iPad16,1": "iPad mini (A17 Pro)",
    "iPad16,2": "iPad mini (A17 Pro)",
    "iPad11,3": "iPad Air (3rd gen)",
    "iPad11,4": "iPad Air (3rd gen)",
    "iPad13,1": "iPad Air (4th gen)",
    "iPad13,2": "iPad Air (4th gen)",
    "iPad13,16": "iPad Air (5th gen)",
    "iPad13,17": "iPad Air (5th gen)",
    "iPad14,8": 'iPad Air 11" (M2)',
    "iPad14,9": 'iPad Air 11" (M2)',
    "iPad14,10": 'iPad Air 13" (M2)',
    "iPad14,11": 'iPad Air 13" (M2)',
    "iPad15,3": 'iPad Air 11" (M3)',
    "iPad15,4": 'iPad Air 11" (M3)',
    "iPad15,5": 'iPad Air 13" (M3)',
    "iPad15,6": 'iPad Air 13" (M3)',
    "iPad8,1": 'iPad Pro 11" (1st gen)',
    "iPad8,2": 'iPad Pro 11" (1st gen)',
    "iPad8,3": 'iPad Pro 11" (1st gen)',
    "iPad8,4": 'iPad Pro 11" (1st gen)',
    "iPad8,5": 'iPad Pro 12.9" (3rd gen)',
    "iPad8,6": 'iPad Pro 12.9" (3rd gen)',
    "iPad8,7": 'iPad Pro 12.9" (3rd gen)',
    "iPad8,8": 'iPad Pro 12.9" (3rd gen)',
    "iPad8,9": 'iPad Pro 11" (2nd gen)',
    "iPad8,10": 'iPad Pro 11" (2nd gen)',
    "iPad8,11": 'iPad Pro 12.9" (4th gen)',
    "iPad8,12": 'iPad Pro 12.9" (4th gen)',
    "iPad13,4": 'iPad Pro 11" (M1)',
    "iPad13,5": 'iPad Pro 11" (M1)',
    "iPad13,6": 'iPad Pro 11" (M1)',
    "iPad13,7": 'iPad Pro 11" (M1)',
    "iPad13,8": 'iPad Pro 12.9" (M1)',
    "iPad13,9": 'iPad Pro 12.9" (M1)',
    "iPad13,10": 'iPad Pro 12.9" (M1)',
    "iPad13,11": 'iPad Pro 12.9" (M1)',
    "iPad14,3": 'iPad Pro 11" (M2)',
    "iPad14,4": 'iPad Pro 11" (M2)',
    "iPad14,5": 'iPad Pro 12.9" (M2)',
    "iPad14,6": 'iPad Pro 12.9" (M2)',
    "iPad16,3": 'iPad Pro 11" (M4)',
    "iPad16,4": 'iPad Pro 11" (M4)',
    "iPad16,5": 'iPad Pro 13" (M4)',
    "iPad16,6": 'iPad Pro 13" (M4)',
    "iPad17,1": 'iPad Pro 11" (M5)',
    "iPad17,2": 'iPad Pro 11" (M5)',
    "iPad17,3": 'iPad Pro 13" (M5)',
    "iPad17,4": 'iPad Pro 13" (M5)',
}

_APPLE_MODEL_ID_RE = re.compile(r"\b(iPhone\d+,\d+|iPad\d+,\d+)\b")

_GENERIC_DEVICE_NAMES = frozenset({
    "",
    "iphone",
    "ipad",
    "ipod touch",
    "poster 设备",
    "poster 客户端",
    "当前设备",
    "未命名设备",
})


def resolve_apple_model_id(identifier: str) -> str:
    """Resolve an Apple hardware identifier like 'iPhone17,2' to its marketing name."""
    raw = str(identifier or "").strip()
    if not raw:
        return ""
    return APPLE_DEVICE_MODELS.get(raw, raw)


def normalize_device_name(name: str, *, fallback: str = "") -> str:
    """Normalize a client-reported device name, expanding any raw Apple hardware IDs."""
    raw = str(name or "").strip()
    if not raw:
        return fallback
    direct = APPLE_DEVICE_MODELS.get(raw)
    if direct:
        return direct
    return _APPLE_MODEL_ID_RE.sub(lambda m: APPLE_DEVICE_MODELS.get(m.group(1), m.group(1)), raw)


def is_specific_device_name(name: str) -> bool:
    """Return True if a device name identifies a concrete model or custom device name."""
    return str(name or "").strip().lower() not in _GENERIC_DEVICE_NAMES
