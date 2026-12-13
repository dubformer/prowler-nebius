"""Nebius AI Cloud provider for Prowler, loaded as an external plug-in through entry points."""

import os

__version__ = "0.1.0"

# The Nebius SDK talks gRPC from background threads, and Prowler forks subprocesses during a scan (the Kingfisher
# secrets scanner). gRPC's fork handlers are not needed in those children; with them on, gRPC logs
# "Other threads are currently calling into gRPC, skipping fork() handlers" in the middle of the progress bar.
# Set before the SDK imports grpc; values the user exported win.
os.environ.setdefault("GRPC_ENABLE_FORK_SUPPORT", "false")
os.environ.setdefault("GRPC_VERBOSITY", "ERROR")
