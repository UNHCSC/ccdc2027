from abc import ABCMeta, abstractmethod
from typing import Callable, Tuple, List
from datetime import datetime

import lib.config
from lib.types import Status, MonitorType


class BaseMonitor(metaclass=ABCMeta):
    """
    Base class for monitoring services.

    Used to monitor any aspect of a system, from a user's ssh config to DNS configs.
    """

    @staticmethod
    @abstractmethod
    def monitor_type() -> MonitorType:
        pass

    @staticmethod
    @abstractmethod
    def config_key() -> str:
        """
        Which key in the config should result in this class being called
        """
        pass

    @staticmethod
    @abstractmethod
    def generate_config(cli: List[str]) -> dict:
        """
        Generate a config that will go under the config_key().

        Content can be arbitrary as long as it can be safely written and read from a yaml file

        Args:
            cli: List of values passed from the cli
        """
        pass

    @abstractmethod
    def __init__(self, callback: Callable[[Status, str], None], config: dict) -> None:
        """
        Create a start a monitoring service using given config.

        Args:
            callback: Function to call when a change is detected with a status value and message
            config: Initial config from master config file
        """
        pass

    @abstractmethod
    def start(self):
        """
        Start monitoring service.
        """
        pass

    @abstractmethod
    def stop(self):
        """
        Stop monitoring service.
        """
        pass

    @abstractmethod
    def reset(self, force: bool) -> Status:
        """
        Attempt to reset 
        """
        pass

    @abstractmethod
    def check(self) -> Tuple[Status, str]:
        """
        Get current status of monitored service with a log message.
        """
        pass

    @abstractmethod
    def get_history(self) -> List[Tuple[Status, str, datetime]]:
        """
        Get all current logs / status for a service.
        """
        pass

    @abstractmethod
    def get_history_range(self, millis: int) -> List[Tuple[Status, str, datetime]]:
        """
        Get all current logs / status for a service.
        """
        pass
