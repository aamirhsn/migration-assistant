from __future__ import annotations

from abc import ABC, abstractmethod

from .context import TroubleshootingContext
from .schema import AnalysisDraft


class Reasoner(ABC):
    name = "abstract"

    @abstractmethod
    def analyse(self, ctx: TroubleshootingContext) -> AnalysisDraft: ...
