
import requests
from bs4 import BeautifulSoup
from pathlib import Path
import re


BASE_URL = "https://dsj.punjab.gov.pk"


class CaptchaVerificationFailed(Exception):
    pass


class CaptchaChallengeRequired(Exception):
    def __init__(
        self,
        client,
        district,
        district_id,
        case_number,
        question,
    ):
        super().__init__("Official CAPTCHA requires a manual answer.")
        self.client = client
        self.district = district
        self.district_id = district_id
        self.case_number = case_number
        self.question = question


class PunjabCourtClient:

    def __init__(self):
        self.session = requests.Session()

        self.session.headers.update({
            "User-Agent": (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                "AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36"
            )
        })

    # GET ALL DISTRICTS
    def get_districts(self):

        response = self.session.get(
            BASE_URL,
            timeout=30
        )

        response.raise_for_status()

        soup = BeautifulSoup(response.text, "html.parser")

        dropdown = soup.find("select", id="district_id")

        if not dropdown:
            raise Exception("District dropdown not found.")

        return {
            option.get_text(strip=True): option["value"]
            for option in dropdown.find_all("option")
            if option.get("value")
        }

    # Read a CAPTCHA question and auto-answer supported arithmetic questions.
    def get_search_captcha(self):

        response = self.session.get(
            BASE_URL,
            timeout=30
        )

        response.raise_for_status()

        soup = BeautifulSoup(response.text, "html.parser")

        form = soup.find("form", id="frm_search")

        if not form:
            raise Exception("Search form not found.")

        captcha = form.find(id="captcha_code")

        if not captcha:
            raise Exception("CAPTCHA not found.")

        question = captcha.get_text(strip=True)

        match = re.search(r"(\d+)\s*\+\s*(\d+)", question)
        if not match:
            return question, None
        answer = int(match.group(1)) + int(match.group(2))
        return question, str(answer)

    # SEARCH CASE
    def search_case(self, district_id, case_no, captcha_answer):
        params = {
            "district_id": district_id,
            "case_no": case_no,
            "fir_no": "",
            "fir_year": "",
            "policestation_id": "",
            "confirmCaptcha": captcha_answer
        }

        response = self.session.get(
            f"{BASE_URL}/search",
            params=params,
            headers={
                "Referer": BASE_URL + "/"
            },
            timeout=30
        )

        response.raise_for_status()

        soup = BeautifulSoup(
            response.text,
            "html.parser"
        )

        page_text = soup.get_text(" ", strip=True)

        if "Security Verification Failed" in page_text:
            raise CaptchaVerificationFailed("CAPTCHA verification failed.")

        if "No record found" in page_text:
            raise Exception("No case record found.")

        detail_links = []

        for link in soup.find_all("a", href=True):

            href = link["href"]

            if "/casedetail/" in href:

                detail_links.append(
                    requests.compat.urljoin(
                        BASE_URL,
                        href
                    )
                )

        if not detail_links:
            raise Exception("Case detail link not found.")

        return {
            "html": response.text,
            "url": response.url,
            "detail_url": detail_links[0]
        }

    # FETCH CASE DETAIL PAGE
    def get_case_detail(self, detail_url):

        response = self.session.get(
            detail_url,
            headers={
                "Referer": BASE_URL + "/"
            },
            timeout=30
        )

        response.raise_for_status()

        return BeautifulSoup(
            response.text,
            "html.parser"
        )

    # CLEAN TEXT
    def clean_text(self, value):

        if not value:
            return None

        value = re.sub(r"\s+", " ", value).strip()

        return value if value else None

    # EXTRACT CASE INFORMATION
    def clean_case_data(
        self,
        search_soup,
        detail_soup,
        district,
        district_id,
        case_no,
        search_url,
        detail_url
    ):

        case_info = {
            "district": district,
            "district_id": district_id,
            "case_number": case_no,
            "case_title": None,
            "case_title_urdu": None,
            "case_status": None,
            "case_category": None,
            "institution_number": None,
            "institution_date": None,
            "fir_number": None,
            "fir_year": None,
            "police_station": None,
            "offence": None,
            "judge_name": None,
            "court_name": None,
            "court_location": None,
            "current_stage": None,
            "next_hearing_date": None
        }

        proceeding_history = []

        # SEARCH RESULT TABLE
        for table in search_soup.find_all("table"):

            rows = table.find_all("tr")

            if not rows:
                continue

            headers = [
                self.clean_text(cell.get_text(" ", strip=True))
                for cell in rows[0].find_all(["th", "td"])
            ]

            if "Case Title" not in headers:
                continue

            for tr in rows[1:]:

                values = [
                    self.clean_text(cell.get_text(" ", strip=True))
                    for cell in tr.find_all(["th", "td"])
                ]

                if len(values) != len(headers):
                    continue

                record = dict(zip(headers, values))

                case_info["case_title"] = record.get("Case Title")
                case_info["case_category"] = record.get("Category/FIR")
                case_info["judge_name"] = record.get("Judge")
                case_info["current_stage"] = record.get("Stage")
                case_info["next_hearing_date"] = record.get(
                    "Next Hearing/ Decision Date"
                )

                break

        # DETAIL PAGE TITLE
        headings = [
            self.clean_text(h.get_text(" ", strip=True))
            for h in detail_soup.find_all(["h1", "h2", "h3", "h4"])
        ]

        for heading in headings:

            if heading and any(
                "\u0600" <= char <= "\u06ff"
                for char in heading
            ):

                if case_info["case_title"]:
                    urdu_match = re.search(
                        r"[\u0600-\u06ff].*",
                        heading
                    )

                    if urdu_match:
                        case_info["case_title_urdu"] = (
                            urdu_match.group(0).strip()
                        )

                break

        # DETAIL TABLES
        for table in detail_soup.find_all("table"):

            rows = table.find_all("tr")

            if not rows:
                continue

            headers = [
                self.clean_text(cell.get_text(" ", strip=True))
                for cell in rows[0].find_all(["th", "td"])
            ]

            # CASE INFORMATION TABLE
            if "Case Status" in headers:

                for tr in rows[1:]:

                    values = [
                        self.clean_text(cell.get_text(" ", strip=True))
                        for cell in tr.find_all(["th", "td"])
                    ]

                    if len(values) != len(headers):
                        continue

                    record = dict(zip(headers, values))

                    if record.get("Case Status"):
                        case_info["case_status"] = record.get("Case Status")

                    institution = record.get("Institution No. & Date")

                    if institution:
                        parts = institution.split("/", 1)

                        if len(parts) == 2:
                            case_info["institution_number"] = parts[0].strip()
                            case_info["institution_date"] = parts[1].strip()

                    case_info["case_category"] = (
                        record.get("Case Category")
                        or case_info["case_category"]
                    )

            # FIR INFORMATION
            if "FIR No" in headers:

                for tr in rows[1:]:

                    values = [
                        self.clean_text(cell.get_text(" ", strip=True))
                        for cell in tr.find_all(["th", "td"])
                    ]

                    if len(values) != len(headers):
                        continue

                    record = dict(zip(headers, values))

                    case_info["fir_number"] = record.get("FIR No")
                    case_info["fir_year"] = record.get("FIR Year")
                    case_info["police_station"] = record.get("Police Station")
                    case_info["offence"] = record.get("Offence")

            # PROCEEDING HISTORY
            history_header_index = None
            history_headers = []
            for row_index, row in enumerate(rows):
                row_headers = [
                    self.clean_text(cell.get_text(" ", strip=True))
                    for cell in row.find_all(["th", "td"])
                ]
                if "Proceeding Date" in row_headers and "Stage" in row_headers:
                    history_header_index = row_index
                    history_headers = row_headers
                    break

            if history_header_index is not None:
                for tr in rows[history_header_index + 1:]:

                    values = [
                        self.clean_text(cell.get_text(" ", strip=True))
                        for cell in tr.find_all(["th", "td"])
                    ]

                    if len(values) != len(history_headers):
                        continue

                    record = dict(zip(history_headers, values))

                    proceeding_history.append({
                        "serial_number": record.get("Sr. #"),
                        "proceeding_date": record.get("Proceeding Date"),
                        "stage": record.get("Stage"),
                        "short_order": record.get("Short Order")
                    })

        # JUDGE AND COURT INFORMATION
        for heading in headings:

            if not heading:
                continue

            if "Civil Judge" in heading or "Judge" in heading:

                judge_parts = heading.split(",", 1)

                case_info["judge_name"] = judge_parts[0].strip()

                if len(judge_parts) > 1:

                    court_parts = judge_parts[1].strip().split(",", 1)

                    case_info["court_name"] = court_parts[0].strip()

                    if len(court_parts) > 1:
                        case_info["court_location"] = (
                            court_parts[1].strip()
                        )

                break

        # USE LATEST PROCEEDING DATE IF SEARCH DATE IS MISSING
        if not case_info["next_hearing_date"] and proceeding_history:

            case_info["next_hearing_date"] = (
                proceeding_history[0]["proceeding_date"]
            )

        return {
            "success": True,

            "case_information": case_info,

            "proceeding_history": proceeding_history,

            "source": {
                "search_url": search_url,
                "detail_url": detail_url
            }
        }

    def _resolve_district(self, district_name, case_no):
        case_no = str(case_no).strip()

        if not case_no.isdigit():
            raise ValueError("Invalid case number.")

        districts = self.get_districts()

        matched_district = next(
            (
                name for name in districts
                if name.lower() == district_name.strip().lower()
            ),
            None
        )

        if not matched_district:
            raise ValueError(
                f"Invalid district: {district_name}"
            )

        district_id = districts[matched_district]

        print("Searching Case:", case_no)
        print("District:", matched_district)

        return case_no, matched_district, district_id

    def _finish_case_search(self, district, district_id, case_no, captcha_answer):
        search_result = self.search_case(
            district_id,
            case_no,
            captcha_answer,
        )

        search_soup = BeautifulSoup(
            search_result["html"],
            "html.parser"
        )

        detail_soup = self.get_case_detail(
            search_result["detail_url"]
        )

        return self.clean_case_data(
            search_soup=search_soup,
            detail_soup=detail_soup,
            district=district,
            district_id=district_id,
            case_no=case_no,
            search_url=search_result["url"],
            detail_url=search_result["detail_url"]
        )

    # MAIN HELPER FUNCTION
    def fetch_case_details(self, district_name, case_no):
        case_no, district, district_id = self._resolve_district(
            district_name,
            case_no,
        )
        question, answer = self.get_search_captcha()
        if answer is None:
            raise CaptchaChallengeRequired(
                self,
                district,
                district_id,
                case_no,
                question,
            )
        try:
            return self._finish_case_search(district, district_id, case_no, answer)
        except CaptchaVerificationFailed:
            question, _ = self.get_search_captcha()
            raise CaptchaChallengeRequired(
                self,
                district,
                district_id,
                case_no,
                question,
            )

    def complete_case_search(
        self,
        district_name,
        case_no,
        district_id,
        captcha_answer,
    ):
        try:
            return self._finish_case_search(
                district_name,
                district_id,
                case_no,
                captcha_answer,
            )
        except CaptchaVerificationFailed:
            question, _ = self.get_search_captcha()
            raise CaptchaChallengeRequired(
                self,
                district_name,
                district_id,
                case_no,
                question,
            )


# REUSABLE FUNCTION
def fetch_case_details(district_name, case_no):

    client = PunjabCourtClient()

    return client.fetch_case_details(
        district_name,
        case_no
    )
