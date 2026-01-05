package authz  

default allow := false
default tenant := null
# Variables to use in different rules
arn = input.arn  
arn_parts = parse_arn(arn)  # split arn  
subj = input.subj 
subj_parts= parse_subject(subj)  
subj_num =to_number(subj_parts[1])
filename = arn_parts.database

no_access = "NO ACCESS"

#============SPLIT====================
# Function to split ARN 
parse_arn(arn) = parsed if {   
    parts := split(arn, ":")  
    # Checking a count of arn elements 
    count(parts) == 5  
 
    parsed = {  
        "partition": parts[0],  
        "service": parts[1],  
        "account_id": to_number(split(parts[2], "-")[1]),  
        "region": parts[3],  
        "database": split(parts[4], "-")[1],  
    }  
}  

# Function to split subj 
parse_subject(subj) = parsed if{  
    parsed := split(subj, "-")  
    count(parsed) == 2  # Check having 2 parts 
}  


#=====================ALLOW==============================
# check access
allow if {  
    arn_parts.account_id == subj_num
}  

#===================RESPONSE==========================
# response returns the fields in asc alphabetical order
response = {  
      "allow":allow,  
      "reason":reason,  
      "action": "vpn.connect",  
      "resource": resource,  
      "network": network,  
      "constraints": constraints,
      "details": details
}    

#============REASON====================
reason := "tenant has VPN access" if{  
    allow  
} else := "tenant has no VPN access"

#============RESOURCE====================  
resource := {  
    "id": uuid.rfc4122(subj_parts[1]),  
    "region": arn_parts.region,  
    "kind": "vpn-client",  
    "name": subj  
}  

#=============NETWORK========================
network := {
    "iface": sprintf("wg-acme-%d", [subj_num]),
    "vrf_name": "vrf-1111",
    "table_id": 1111
} if {allow
} else := {
    "iface": no_access,
    "vrf_name": no_access,
    "table_id": 0
}

#==============CONSTRAINTS================
constraints := {
    "ttl_seconds": 3600,
    "max_ips": 3
  } if {allow
  }else := {
    "ttl_seconds": 0,
    "max_ips": 0
  }

#=================DETAILS====================
details := {
    "matched rules": matched_rules
}

matched_rules = [ "allow_vpn","tenant_region_match"] if {allow
} else =  "no matched rules"