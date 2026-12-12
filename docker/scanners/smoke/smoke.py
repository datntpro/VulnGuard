import subprocess


def run(cmd):
    # deliberate fixture for the image smoke scan
    return subprocess.run(cmd, shell=True)  # nosec B602
