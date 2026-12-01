from src.qt_gui import main, run_self_test

if __name__ == "__main__":
    import sys
    if "--self-test" in sys.argv:
        try:
            run_self_test()
        except Exception:
            if len(sys.argv) > 2:
                from pathlib import Path
                Path(sys.argv[2]).write_text("Executable self-test failed. Input omitted.\n", encoding="utf-8")
            sys.exit(1)
    else:
        main()
