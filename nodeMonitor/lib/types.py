from enum import Enum, auto


class Status(Enum):
    """
    Status for an history update
    """

    GOOD = auto()
    WARN = auto()
    ERR = auto()


class MonitorType(Enum):
    """
    Whether a monitoring service should have multiple objects or just one.

    This affects how the config is read.
    """

    SINGLE = auto()
    MULTI = auto()