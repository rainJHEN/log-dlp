import argparse
import copy
import importlib
import os
import sys

from log_dlp import __version__

DEFAULT_CONFIG = "/etc/dlp/config.yaml"


def _serve(args: argparse.Namespace) -> int:
    try:
        server = importlib.import_module("log_dlp.server")
        sink_mod = importlib.import_module("log_dlp.sink")
        store_mod = importlib.import_module("log_dlp.admin.store")
        admin_api = importlib.import_module("log_dlp.admin.api")
        pepperwatch = importlib.import_module("log_dlp.admin.pepperwatch")
        lookup_mod = importlib.import_module("log_dlp.admin.lookup")
        import uvicorn
        import uvicorn.config
    except ImportError:
        print('缺少 server 依賴，請安裝含 [server] 的 log-dlp，例如：'
              f'pip install "log-dlp[server] @ git+https://github.com/rainJHEN/log-dlp@v{__version__}"',
              file=sys.stderr)
        return 2
    from log_dlp.config import ConfigError

    path = _config_path(args)
    watcher = server.ConfigWatcher(path)
    try:
        sink = sink_mod.EsSink.from_config(watcher.current())
    except ConfigError as e:
        print(e, file=sys.stderr)
        return 2
    archive = _open_archive(watcher.current())
    if archive is False:
        return 2
    token = admin_api.admin_token()
    store = store_mod.ConfigStore(path)
    # 金鑰指紋跟版本紀錄放在一起；只當函式庫使用時沒有設定檔，不偵測金鑰被換掉。
    # 啟動時就比對一次：沒有任何請求就換金鑰重啟，也要偵測得到
    pepper_watch = pepperwatch.PepperWatch(store.dir)
    pepper_watch.status(watcher.current().pepper)
    # 換算紀錄也跟版本紀錄放在一起；次數上限在這個程序內共用
    lookup_log = lookup_mod.LookupLog(store.dir / lookup_mod.FILE_NAME)
    supervisor = _supervisor_deps(watcher.current(), archive, sink, store.dir, token)
    # 帳號密碼登入頁只在 Demo 模式開：docker-compose.demo.yml 給 DLP_DEMO_LOGIN=1，只認 "1"
    demo_login = os.environ.get("DLP_DEMO_LOGIN") == "1"
    app = server.create_app(watcher, sink, store, admin_token=token, pepper_watch=pepper_watch,
                            lookup_log=lookup_log, rate_limit=lookup_mod.RateLimit(),
                            archive=archive, anchor_sink=sink if archive is not None else None,
                            supervisor=supervisor, demo_login=demo_login)
    # 存取碼只印這一次，印在閘門自己的 stdout（docker compose 的 processor 不把 stdout 送進 ES）
    print(f"設定畫面網址（只在這台電腦開）：http://127.0.0.1:{args.port}/admin?token={token}", flush=True)
    if demo_login:
        # 只印登入頁網址，不印帳號密碼
        print(f"Demo 帳號密碼登入已開啟：http://127.0.0.1:{args.port}/admin/login", flush=True)
    log_config = copy.deepcopy(uvicorn.config.LOGGING_CONFIG)
    log_config.setdefault("filters", {})["hide_access_code"] = {"()": "log_dlp.admin.api.HideAccessCode"}
    log_config["loggers"]["uvicorn.access"]["filters"] = ["hide_access_code"]
    # 封存鏈只能有一個寫入者：維持單一程序（不要加 workers）。
    # proxy_headers=False：uvicorn 預設會照 X-Forwarded-For／-Proto 改寫來源位址與 scheme（信任 127.0.0.1 來的連線），
    # 這會讓「來源只看連線本身」不成立；代理的處理交給閘門自己依 admin.trusted_proxies 判斷
    uvicorn.run(app, host=args.host, port=args.port, log_config=log_config, proxy_headers=False)
    return 0


def _supervisor_deps(cfg, archive, sink, history_dir, admin_code):
    """主管調閱頁的相依：主管存取碼從 DLP_SUPERVISOR_TOKEN 讀（沒設不隨機產生、絕不印出）；
    和設定畫面的存取碼一樣時不採用（工程師的碼不能開主管頁），主管頁不開放並提醒。
    封存有開時才帶封存目錄與金鑰（金鑰在 _open_archive 已驗過）。
    調閱紀錄和查代號的換算紀錄放在一起（history/archive-lookups.jsonl），另送 ES 的 audit-archive。"""
    from log_dlp.admin.supervisor import AUDIT_FILE, AuditLog, SupervisorDeps
    from log_dlp.archive.keys import load_archive_keys, supervisor_token

    sup_token = supervisor_token()
    if sup_token is not None and sup_token.strip() == admin_code.strip():
        print("DLP_SUPERVISOR_TOKEN 和 DLP_ADMIN_TOKEN 設成一樣，工程師用設定畫面的存取碼就能開主管調閱頁，"
              "所以這次不採用：主管調閱頁不開放。請在 .env 把兩個存取碼設成不同的值後重新啟動閘門。",
              file=sys.stderr, flush=True)
        sup_token = None
    audit = AuditLog(history_dir / AUDIT_FILE, es=sink)
    if archive is None:
        return SupervisorDeps(token=sup_token, es=sink, audit=audit)
    return SupervisorDeps(token=sup_token, archive_dir=cfg.archive_dir,
                          keys=load_archive_keys(cfg), es=sink, audit=audit)


def _open_archive(cfg):
    """設定開了封存就讀金鑰、接上封存鏈；沒開回 None，開不起來印白話訊息回 False（金鑰值絕不印出）。"""
    if not cfg.archive_enabled:
        return None
    from log_dlp.archive.keys import load_archive_keys
    from log_dlp.archive.writer import ArchiveError, ArchiveWriter
    from log_dlp.config import ConfigError

    try:
        return ArchiveWriter(cfg.archive_dir, load_archive_keys(cfg))
    except (ConfigError, ArchiveError) as e:
        print(e, file=sys.stderr)
    except OSError as e:
        print(f"封存目錄 {cfg.archive_dir} 無法建立或讀取（{type(e).__name__}），閘門不啟動", file=sys.stderr)
    return False


def _config_path(args: argparse.Namespace) -> str:
    return args.config or os.environ.get("DLP_CONFIG") or DEFAULT_CONFIG


def _restart_chain(args: argparse.Namespace) -> int:
    """在封存鏈尾寫下「從這裡開新鏈」的斷點；金鑰從環境變數讀，絕不印出。"""
    from log_dlp.archive import writer
    from log_dlp.archive.keys import load_archive_keys
    from log_dlp.config import ConfigError, load_config

    try:
        cfg = load_config(_config_path(args))
        keys = load_archive_keys(cfg)
        writer.restart_chain(cfg.archive_dir, keys, args.reason)
    except (ConfigError, writer.ArchiveError) as e:
        print(e, file=sys.stderr)
        return 2
    print(f"已在封存目錄 {cfg.archive_dir} 寫下開新鏈的斷點（原因：{args.reason}）。"
          "之後的完整性檢查會列出這個斷點；現在可以重新啟動閘門。", flush=True)
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="log-dlp")
    parser.add_argument("--version", action="store_true", help="顯示版本")
    sub = parser.add_subparsers(dest="command")
    serve = sub.add_parser("serve", help="啟動 HTTP 服務")
    serve.add_argument("--config", help="設定檔路徑（預設取 DLP_CONFIG，再來是 /etc/dlp/config.yaml）")
    serve.add_argument("--host", default="0.0.0.0")
    serve.add_argument("--port", type=int, default=8080)
    archive = sub.add_parser("archive", help="封存維護指令")
    archive_sub = archive.add_subparsers(dest="archive_command")
    restart = archive_sub.add_parser("restart-chain", help="封存鏈接不上時，明確寫下斷點、從這裡開新鏈")
    restart.add_argument("--reason", required=True, help="為什麼要開新鏈（會寫進封存，完整性檢查時列出）")
    restart.add_argument("--config", help="設定檔路徑（預設取 DLP_CONFIG，再來是 /etc/dlp/config.yaml）")
    args = parser.parse_args(argv)
    if args.version:
        print(f"log-dlp {__version__}")
        return 0
    if args.command == "serve":
        return _serve(args)
    if args.command == "archive" and args.archive_command == "restart-chain":
        return _restart_chain(args)
    if args.command == "archive":
        archive.print_help()
        return 0
    parser.print_help()
    return 0
