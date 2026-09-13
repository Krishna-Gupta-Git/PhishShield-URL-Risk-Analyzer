import whois
from urllib.parse import urlparse
from datetime import datetime


def get_domain_info(url):
    """
    Fetch WHOIS information for a given URL.

    Returns:
        dict: Domain information if successful.
        None: If WHOIS lookup fails.
    """

    try:
        # Make sure the URL has a scheme
        if not url.startswith(("http://", "https://")):
            url = "https://" + url

        # Extract domain
        parsed_url = urlparse(url)
        domain = parsed_url.netloc

        # Remove port if present
        domain = domain.split(":")[0]

        # Remove www.
        if domain.startswith("www."):
            domain = domain[4:]

        if not domain:
            print("WHOIS Error: Could not extract domain")
            return None

        print("WHOIS lookup for:", domain)

        # Perform WHOIS lookup
        data = whois.whois(domain)

        # Creation date
        creation = data.creation_date

        if isinstance(creation, list):
            creation = creation[0]

        # Expiration date
        expiry = data.expiration_date

        if isinstance(expiry, list):
            expiry = expiry[0]

        # Calculate domain age
        age = None

        if creation:
            age = datetime.now().year - creation.year

        # Determine domain status
        if age is None:
            age_status = "Unknown"

        elif age < 1:
            age_status = "⚠️ Very New Domain"

        elif age < 3:
            age_status = "🟡 New Domain"

        else:
            age_status = "🟢 Established Domain"

        return {
            "domain": domain,
            "registrar": data.registrar or "Not Available",
            "creation_date": creation,
            "expiration_date": expiry,
            "domain_age": age,
            "age_status": age_status
        }

    except Exception as e:
        print("WHOIS Error:", e)
        return None