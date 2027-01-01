"""PyInstaller entry point for the ReviewSensei standalone executable."""

import sys

if __name__ == "__main__":
    if sys.argv[1:2] == ["--_review_sensei_digest_worker"]:
        from review_sensei.providers.native_cli import _digest_verifier_main

        raise SystemExit(_digest_verifier_main(sys.argv[2:]))

    from review_sensei.cli import main

    raise SystemExit(main())
