"""
DWC Network Server Emulator

Copyright (C) 2014 polaris-
Copyright (C) 2014 ToadKing
Copyright (C) 2014 AdmiralCurtiss
Copyright (C) 2014 msoucy
Copyright (C) 2015 Sepalani

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU Affero General Public License as
published by the Free Software Foundation, either version 3 of the
License, or (at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU Affero General Public License for more details.

You should have received a copy of the GNU Affero General Public License
along with this program.  If not, see <http://www.gnu.org/licenses/>.
"""

from gamespy_player_search_server import GameSpyPlayerSearchServer
from gamespy_profile_server import GameSpyProfileServer
from gamespy_backend_server import GameSpyBackendServer
from gamespy_natneg_server import GameSpyNatNegServer
from gamespy_qr_server import GameSpyQRServer
from gamespy_server_browser_server import GameSpyServerBrowserServer
from gamespy_gamestats_server import GameSpyGamestatsServer
from nas_server import NasServer
from dls1_server import Dls1Server
from internal_stats_server import InternalStatsServer
from admin_page_server import AdminPageServer
from storage_server import StorageServer
from gamestats_server_http import GameStatsServer
from register_page import RegPageServer

import gamespy.gs_database as gs_database

import socket
import threading
import time

from twisted.internet import reactor
import dwc_config


def wait_for_port(host: str, port: int, timeout: float = 10.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            s.connect((host, port))
            return
        except OSError:
            time.sleep(0.05)
        finally:
            s.close()
    raise RuntimeError(f"Timed out waiting for {host}:{port}")


if __name__ == "__main__":
    """
    Let database initialize before starting any servers.

    This fixes any conflicts where two servers find an uninitialized database
    at the same time and both try to initialize it.
    """

    db = gs_database.GamespyDatabase()
    db.initialize_database()
    db.close()

    # 1. Start GameSpyBackendServer first so manager clients never race on port 27500.
    threading.Thread(target=GameSpyBackendServer().start, daemon=True).start()
    mgr_host, mgr_port = dwc_config.get_ip_port('GameSpyManager')
    wait_for_port("127.0.0.1" if mgr_host == "0.0.0.0" else mgr_host, mgr_port)

    # 2. Register all Twisted services sequentially on the main thread before reactor.run().
    _orig_run = reactor.run
    reactor.run = lambda *a, **kw: None
    try:
        for twisted_server in (
            GameSpyProfileServer,
            GameSpyPlayerSearchServer,
            GameSpyGamestatsServer,
            InternalStatsServer,
            AdminPageServer,
            RegPageServer,
        ):
            twisted_server().start()
    finally:
        reactor.run = _orig_run

    # 3. Start UDP and synchronous HTTP backend threads.
    for bg_server in (
        GameSpyQRServer,
        GameSpyNatNegServer,
        NasServer,
        Dls1Server,
        StorageServer,
        GameStatsServer,
    ):
        threading.Thread(target=bg_server().start, daemon=True).start()

    reactor.run(installSignalHandlers=0)
