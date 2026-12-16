//! The banks on the PayFlex platform and their endpoints.

pub const TEST_ENROLLMENT_URL: &str = "https://3dsecuretest.vakifbank.com.tr:4443/MPIAPI/MPI_Enrollment.aspx";
pub const TEST_VPOS_URL: &str = "https://onlineodemetest.vakifbank.com.tr:4443/VposService/v3/Vposreq.aspx";
pub const TEST_SEARCH_URL: &str = "https://onlineodemetest.vakifbank.com.tr:4443/UIService/Search.aspx";

/// Banks that run the PayFlex MPI/VPOS platform.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bank {
    /// VakıfBank's test environment (the bank issues the test merchant).
    VakifbankTest,
    Vakifbank,
    /// UNVERIFIED: hosts guessed by analogy with VakıfBank's, not taken from a source.
    Ziraat,
    /// UNVERIFIED: hosts guessed by analogy with VakıfBank's, not taken from a source.
    Isbank,
}

/// `(MPI enrollment URL, VPOS URL, search URL)`.
#[derive(Clone, Copy, Debug)]
pub struct Urls {
    pub enrollment: &'static str,
    pub vpos: &'static str,
    pub search: &'static str,
}

impl Bank {
    pub fn urls(self) -> Urls {
        match self {
            Bank::VakifbankTest => {
                Urls { enrollment: TEST_ENROLLMENT_URL, vpos: TEST_VPOS_URL, search: TEST_SEARCH_URL }
            }
            Bank::Vakifbank => Urls {
                enrollment: "https://3dsecure.vakifbank.com.tr:4443/MPIAPI/MPI_Enrollment.aspx",
                vpos: "https://onlineodeme.vakifbank.com.tr:4443/VposService/v3/Vposreq.aspx",
                search: "https://onlineodeme.vakifbank.com.tr:4443/UIService/Search.aspx",
            },
            // UNVERIFIED: the Ziraat and İşbank hosts below are guesses; confirm with the bank.
            Bank::Ziraat => Urls {
                enrollment: "https://3dsecure.ziraatbank.com.tr:4443/MPIAPI/MPI_Enrollment.aspx",
                vpos: "https://onlineodeme.ziraatbank.com.tr:4443/VposService/v3/Vposreq.aspx",
                search: "https://onlineodeme.ziraatbank.com.tr:4443/UIService/Search.aspx",
            },
            Bank::Isbank => Urls {
                enrollment: "https://3dsecure.isbank.com.tr:4443/MPIAPI/MPI_Enrollment.aspx",
                vpos: "https://onlineodeme.isbank.com.tr:4443/VposService/v3/Vposreq.aspx",
                search: "https://onlineodeme.isbank.com.tr:4443/UIService/Search.aspx",
            },
        }
    }

    pub fn from_name(name: &str) -> Option<Bank> {
        Some(match name.to_ascii_lowercase().replace(['-', '_', ' '], "").as_str() {
            "vakifbanktest" | "test" => Bank::VakifbankTest,
            "vakifbank" | "vakif" => Bank::Vakifbank,
            "ziraat" | "ziraatbank" => Bank::Ziraat,
            "isbank" | "isbankasi" => Bank::Isbank,
            _ => return None,
        })
    }
}
