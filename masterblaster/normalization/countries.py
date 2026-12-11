"""Country names -> ISO 3166-1 alpha-2, so sources that report names (Okta, Duo) and sources that report codes
(Entra) fold into the same country. Unknown names are kept as given (visible, never silently dropped)."""
from __future__ import annotations

_ISO = """AF Afghanistan|AX Aland Islands|AL Albania|DZ Algeria|AS American Samoa|AD Andorra|AO Angola|AI Anguilla|
AQ Antarctica|AG Antigua and Barbuda|AR Argentina|AM Armenia|AW Aruba|AU Australia|AT Austria|AZ Azerbaijan|
BS Bahamas|BH Bahrain|BD Bangladesh|BB Barbados|BY Belarus|BE Belgium|BZ Belize|BJ Benin|BM Bermuda|BT Bhutan|
BO Bolivia|BA Bosnia and Herzegovina|BW Botswana|BR Brazil|BN Brunei|BG Bulgaria|BF Burkina Faso|BI Burundi|
KH Cambodia|CM Cameroon|CA Canada|CV Cape Verde|KY Cayman Islands|CF Central African Republic|TD Chad|CL Chile|
CN China|CO Colombia|KM Comoros|CG Congo|CD Democratic Republic of the Congo|CR Costa Rica|CI Ivory Coast|
HR Croatia|CU Cuba|CW Curacao|CY Cyprus|CZ Czech Republic|DK Denmark|DJ Djibouti|DM Dominica|DO Dominican Republic|
EC Ecuador|EG Egypt|SV El Salvador|GQ Equatorial Guinea|ER Eritrea|EE Estonia|SZ Eswatini|ET Ethiopia|FJ Fiji|
FI Finland|FR France|GF French Guiana|PF French Polynesia|GA Gabon|GM Gambia|GE Georgia|DE Germany|GH Ghana|
GI Gibraltar|GR Greece|GL Greenland|GD Grenada|GP Guadeloupe|GU Guam|GT Guatemala|GG Guernsey|GN Guinea|
GW Guinea-Bissau|GY Guyana|HT Haiti|HN Honduras|HK Hong Kong|HU Hungary|IS Iceland|IN India|ID Indonesia|IR Iran|
IQ Iraq|IE Ireland|IM Isle of Man|IL Israel|IT Italy|JM Jamaica|JP Japan|JE Jersey|JO Jordan|KZ Kazakhstan|KE Kenya|
KI Kiribati|KP North Korea|KR South Korea|XK Kosovo|KW Kuwait|KG Kyrgyzstan|LA Laos|LV Latvia|LB Lebanon|
LS Lesotho|LR Liberia|LY Libya|LI Liechtenstein|LT Lithuania|LU Luxembourg|MO Macao|MG Madagascar|MW Malawi|
MY Malaysia|MV Maldives|ML Mali|MT Malta|MH Marshall Islands|MQ Martinique|MR Mauritania|MU Mauritius|YT Mayotte|
MX Mexico|FM Micronesia|MD Moldova|MC Monaco|MN Mongolia|ME Montenegro|MS Montserrat|MA Morocco|MZ Mozambique|
MM Myanmar|NA Namibia|NR Nauru|NP Nepal|NL Netherlands|NC New Caledonia|NZ New Zealand|NI Nicaragua|NE Niger|
NG Nigeria|MK North Macedonia|MP Northern Mariana Islands|NO Norway|OM Oman|PK Pakistan|PW Palau|PS Palestine|
PA Panama|PG Papua New Guinea|PY Paraguay|PE Peru|PH Philippines|PL Poland|PT Portugal|PR Puerto Rico|QA Qatar|
RE Reunion|RO Romania|RU Russia|RW Rwanda|KN Saint Kitts and Nevis|LC Saint Lucia|VC Saint Vincent and the Grenadines|
WS Samoa|SM San Marino|ST Sao Tome and Principe|SA Saudi Arabia|SN Senegal|RS Serbia|SC Seychelles|SL Sierra Leone|
SG Singapore|SX Sint Maarten|SK Slovakia|SI Slovenia|SB Solomon Islands|SO Somalia|ZA South Africa|SS South Sudan|
ES Spain|LK Sri Lanka|SD Sudan|SR Suriname|SE Sweden|CH Switzerland|SY Syria|TW Taiwan|TJ Tajikistan|TZ Tanzania|
TH Thailand|TL Timor-Leste|TG Togo|TO Tonga|TT Trinidad and Tobago|TN Tunisia|TR Turkey|TM Turkmenistan|
TC Turks and Caicos Islands|TV Tuvalu|UG Uganda|UA Ukraine|AE United Arab Emirates|GB United Kingdom|
US United States|UY Uruguay|UZ Uzbekistan|VU Vanuatu|VA Vatican City|VE Venezuela|VN Vietnam|
VG British Virgin Islands|VI U.S. Virgin Islands|YE Yemen|ZM Zambia|ZW Zimbabwe"""

# other spellings seen in identity-provider logs
_ALIASES = {"united states of america": "US", "usa": "US", "u.s.a.": "US", "uk": "GB", "great britain": "GB",
            "england": "GB", "russian federation": "RU", "korea, republic of": "KR", "republic of korea": "KR",
            "korea": "KR", "viet nam": "VN", "czechia": "CZ", "turkiye": "TR", "türkiye": "TR", "the netherlands": "NL",
            "holland": "NL", "cote d'ivoire": "CI", "côte d'ivoire": "CI", "iran, islamic republic of": "IR",
            "taiwan, province of china": "TW", "hong kong sar": "HK", "macau": "MO", "swaziland": "SZ",
            "macedonia": "MK", "burma": "MM", "cabo verde": "CV", "brunei darussalam": "BN",
            "lao people's democratic republic": "LA",
            "syrian arab republic": "SY", "moldova, republic of": "MD", "tanzania, united republic of": "TZ",
            "bolivia, plurinational state of": "BO", "venezuela, bolivarian republic of": "VE", "réunion": "RE"}

NAME_TO_ISO = {name.strip().lower(): code for code, name in
               (item.strip().split(" ", 1) for item in _ISO.replace("\n", "").split("|"))}
NAME_TO_ISO.update(_ALIASES)
ISO_CODES = set(NAME_TO_ISO.values())


def to_iso(value) -> str | None:
    """'France' / 'FR' / 'fr' -> 'FR'; unknown names are returned unchanged; empty -> None."""
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    if len(text) == 2 and text.upper() in ISO_CODES:
        return text.upper()
    return NAME_TO_ISO.get(text.lower(), text)
