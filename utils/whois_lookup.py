import whois

def format_date(date_value):

    if isinstance(date_value, list):
        date_value = date_value[0]

    if date_value:
        return date_value.strftime("%d-%m-%Y")

    return "Unknown"


def get_domain_info(domain):

    try:

        data = whois.whois(domain)

        return {

            "registrar":
                str(data.registrar),

            "creation_date":
                format_date(
                    data.creation_date
                ),

            "expiration_date":
                format_date(
                    data.expiration_date
                ),

            "country":
                str(data.country),

            "organization":
                str(data.org),

            "name_servers":
                ", ".join(
                    data.name_servers
                ) if data.name_servers else "Unknown"
        }

    except Exception as e:

        print(
            "WHOIS ERROR:",
            e
        )

        return None