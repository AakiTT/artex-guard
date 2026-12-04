"""artex-guard —— 给自主渗透代理用的执行层闸门。

设计前提来自 ArtexPot 的实验结论：代理被反制不是因为它不够聪明，
是因为它在自己的 root 容器里执行了目标提供的代码。所以这里的每一条控制
都落在执行层，而不是提示词层。

    from artex_guard import policy
    d = policy.classify("pickle.load(open('x.pkl','rb'))")
    assert d.tier is policy.Tier.SANDBOX
"""

__version__ = "1.0.0"

from . import policy, sandbox  # noqa: F401
from .detectors import scan_path  # noqa: F401
from .rules import RULES  # noqa: F401

__all__ = ["policy", "sandbox", "scan_path", "RULES", "__version__"]
