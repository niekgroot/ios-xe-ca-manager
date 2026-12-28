"""A throwaway service wired to the simulated CA, with some history in it."""
import atexit
import shutil
import tempfile
from pathlib import Path

from .config import make
from .csr import generate
from .service import Service
from .sim import SimCA


def demo_service(sim=None, history=True, echo=None, **extra):
    d = Path(tempfile.mkdtemp(prefix="iosca-demo-"))
    atexit.register(shutil.rmtree, d, True)
    if sim is None:
        sim = SimCA()
        if history:
            for cn, age in (("branch-rtr-07.example.com", 345), ("branch-rtr-08.example.com", 200),
                            ("old-kiosk.example.com", 380), ("branch-rtr-07.example.com", 2), ("camera-12.example.com", 350)):
                sim.sign(generate(cn, "Example")[1], age=age)
            sim.add(generate("branch-rtr-09.example.com", "Example")[1])
    # The certificate server is not given, so it is read from the (simulated) router.
    svc = Service(make("corp-devices", d / "data", d / "logs", user="demo", **extra), sim.channel, 0, echo)
    svc.sim = sim
    return svc
