from setuptools import setup, find_packages

setup(
    name            = "okta-onboarding",
    version         = "1.0.0",
    description     = "End-to-end Okta SAML and OIDC application onboarding automation",
    packages        = find_packages(),
    python_requires = ">=3.10",
    install_requires = [
        "requests>=2.31.0",
        "python-dotenv>=1.0.0",
        "rich>=13.0.0",
    ],
    entry_points = {
        "console_scripts": [
            "okta-onboard=okta_onboarding.__main__:main",
        ],
    },
)
