"""ArmanPro VPN theme & nature-cyber glassmorphism palette."""
from dataclasses import dataclass


@dataclass(frozen=True)
class ThemePalette:
    bg_primary: str
    bg_card: str
    bg_card_alt: str
    border: str
    accent: str
    accent_glow: str
    danger: str
    warn: str
    text_primary: str
    text_secondary: str


DARK_PALETTE = ThemePalette(
    bg_primary="#071318",
    bg_card="#CC0D2029",
    bg_card_alt="#B3112B36",
    border="#2A4D59",
    accent="#00E6A8",
    accent_glow="#3300E6A8",
    danger="#FF5252",
    warn="#FFB74D",
    text_primary="#F1F8F9",
    text_secondary="#9BBAC4",
)

LIGHT_PALETTE = ThemePalette(
    bg_primary="#ECF6F4",
    bg_card="#E6FFFFFF",
    bg_card_alt="#DCF2F9F7",
    border="#B8DBD3",
    accent="#009E73",
    accent_glow="#26009E73",
    danger="#D32F2F",
    warn="#E65100",
    text_primary="#0B232B",
    text_secondary="#4B6A75",
)


def get_palette(dark: bool = True) -> ThemePalette:
    return DARK_PALETTE if dark else LIGHT_PALETTE
