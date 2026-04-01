from .config import LOG_LEVEL
from .pipeline import run_pipeline
from .utils import configure_logging


def main() -> None:
    configure_logging(LOG_LEVEL)
    run_pipeline()


if __name__ == "__main__":
    main()