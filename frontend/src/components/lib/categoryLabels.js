// categoryLabels.js - Maps Suricata's built-in alert.category classifications
// (its rule classtype description, e.g. "Attempted Administrator Privilege
// Gain") onto a small, fixed set of SOC-friendly display groups.
//
// Suricata ships a fixed classification.config with ~40 standard category
// descriptions -- this dictionary covers that full standard set so any alert
// gets a meaningful group regardless of which categories happen to appear in
// a given dataset, and anything genuinely unrecognized folds into "Other"
// rather than each rare category getting its own pie slice.
//
// Each group has a permanently fixed color slot (see CATEGORY_GROUPS below)
// so the same group always renders in the same color, whether or not it's
// present in the current view -- assigning color by position in whatever
// happens to be on screen would repaint every other slice's color the
// moment one category disappears (e.g. toggling deduplication).

export const CATEGORY_GROUPS = [
  "Intrusion Attempt",
  "Malware & C2 Activity",
  "Reconnaissance & Scanning",
  "Web Application Attacks",
  "Denial of Service",
  "Suspicious Activity",
  "Policy Violation",
  "Protocol & Network Activity",
];

export const OTHER_GROUP = "Other";

const RAW_CATEGORY_TO_GROUP = {
  // Intrusion Attempt
  "Attempted Administrator Privilege Gain": "Intrusion Attempt",
  "Attempted User Privilege Gain": "Intrusion Attempt",
  "Unsuccessful User Privilege Gain": "Intrusion Attempt",
  "Successful Administrator Privilege Gain": "Intrusion Attempt",
  "Successful User Privilege Gain": "Intrusion Attempt",
  "Executable Code was Detected": "Intrusion Attempt",
  "Exploit Kit Activity Detected": "Intrusion Attempt",
  "Targeted Malicious Activity was Detected": "Intrusion Attempt",
  "Successful Credential Theft Detected": "Intrusion Attempt",

  // Malware & C2 Activity
  "A Network Trojan was Detected": "Malware & C2 Activity",
  "Malware Command and Control Activity Detected": "Malware & C2 Activity",
  "Domain Observed Used for C2 Detected": "Malware & C2 Activity",
  "Cryptocurrency Mining Activity Detected": "Malware & C2 Activity",
  "Possibly Unwanted Program Detected": "Malware & C2 Activity",

  // Reconnaissance & Scanning
  "Attempted Information Leak": "Reconnaissance & Scanning",
  "Information Leak": "Reconnaissance & Scanning",
  "Large Scale Information Leak": "Reconnaissance & Scanning",
  "Detection of a Network Scan": "Reconnaissance & Scanning",
  "Device Retrieving External IP Address Detected": "Reconnaissance & Scanning",

  // Web Application Attacks
  "Web Application Attack": "Web Application Attacks",
  "Access to a Potentially Vulnerable Web Application": "Web Application Attacks",
  "Decode of an RPC Query": "Web Application Attacks",

  // Denial of Service
  "Attempted Denial of Service": "Denial of Service",
  "Denial of Service": "Denial of Service",
  "Detection of a Denial of Service Attack": "Denial of Service",

  // Suspicious Activity
  "A Suspicious Filename was Detected": "Suspicious Activity",
  "An Attempted Login Using a Suspicious Username was Detected": "Suspicious Activity",
  "A Suspicious String was Detected": "Suspicious Activity",
  "A System Call was Detected": "Suspicious Activity",
  "A Client was Using an Unusual Port": "Suspicious Activity",
  "Possible Social Engineering Attempted": "Suspicious Activity",
  "Misc Attack": "Suspicious Activity",
  "Potentially Bad Traffic": "Suspicious Activity",
  "Attempt to Login By a Default Username and Password": "Suspicious Activity",

  // Policy Violation
  "Potential Corporate Privacy Violation": "Policy Violation",

  // Protocol & Network Activity
  "Generic Protocol Command Decode": "Protocol & Network Activity",
  "Detection of a Non-Standard Protocol or Event": "Protocol & Network Activity",
  "A TCP Connection was Detected": "Protocol & Network Activity",
  "Misc Activity": "Protocol & Network Activity",
  "Not Suspicious Traffic": "Protocol & Network Activity",
  "Unknown Traffic": "Protocol & Network Activity",
  "Normal Traffic": "Protocol & Network Activity",
};

export function getCategoryGroup(rawCategory) {
  if (!rawCategory) return OTHER_GROUP;
  return RAW_CATEGORY_TO_GROUP[rawCategory] || OTHER_GROUP;
}
