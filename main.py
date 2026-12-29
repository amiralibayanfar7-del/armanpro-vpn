"""Entry point for ArmanPro VPN."""
import flet as ft

from logsetup import setup_logging
from single_instance import ensure_single_instance
from ui import main_ui


def main() -> None:
    setup_logging()
    ensure_single_instance("ArmanProVPN_Mutex")
    ft.app(target=main_ui)


if __name__ == "__main__":
    main()
