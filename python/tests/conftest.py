import os

# The fake provider is on localhost; never send it through an HTTP proxy from the environment.
os.environ["NO_PROXY"] = os.environ["no_proxy"] = "127.0.0.1,localhost"
