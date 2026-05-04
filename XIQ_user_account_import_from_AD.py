#!/usr/bin/env python3
import json
import requests
import sys
import os
import time
import getpass
import logging
from ldap3 import Server, Connection, ALL, NTLM, SUBTREE
####################################
# written by:   Tim Smith
# e-mail:       tismith@extremenetworks.com
# date:         5 Dec 2025
# version:      1.0.0
####################################


# Global Variables - ADD CORRECT VALUES
server_name = "enter the server name/ IP"
domain_name = "enter the domain name"
user_name = "enter AD username"
password = " enter AD password"
distinguished_name = "Enter Distinguished Name string"

#IDLE TIMEOUT for XIQ Created User in minutes
idle_timeout = 30

#AD MaxPageSize 
page = 1000
#AD Filter to search
AD_Filter = ""

#XIQ MaxPageSize (max is 100)
pageSize = 100

## TOKEN permission needs - "account-user-list ","account-user-create "
XIQ_API_token = ""


#-------------------------
# logging
PATH = os.path.dirname(os.path.abspath(__file__))
logging.basicConfig(
    filename='{}/XIQ-User-Import.log'.format(PATH),
    filemode='a',
    level=os.environ.get("LOGLEVEL", "INFO"),
    format= '%(asctime)s: %(name)s - %(levelname)s - %(message)s', datefmt='%Y-%m-%d %H:%M:%S'
)

# userAccountControl codes used for disabled accounts
ldap_disable_codes = ['514','642','66050','66178']

URL = "https://api.extremecloudiq.com"
headers = {"Accept": "application/json", "Content-Type": "application/json"}


# AD LDAP Functions
def retrieveADUsers(ad_group):
    #Building search base from fqdn
    subdir_list = domain_name.split('.')
    tdl = subdir_list[-1]
    subdir_list = subdir_list[:-1]
    if subdir_list:
        SearchBase = 'DC=' + ',DC='.join(subdir_list) + ',DC=' + tdl
    else:
        SearchBase = 'DC=' + tdl
    ad_result = []
    try:
        server = Server(server_name, get_info=ALL)
        conn = Connection(server, user='{}\\{}'.format(domain_name, user_name), password=password, authentication=NTLM, auto_bind=True)
        conn.search(
            search_base= SearchBase,
            search_filter='(&(objectClass=user)(memberof:1.2.840.113556.1.4.1941:={}){})'.format(ad_group,AD_Filter),
            search_scope=SUBTREE,
            attributes = ['objectClass', 'userAccountControl', 'sAMAccountName', 'name', 'mail'],
            paged_size = page)
        ad_result.extend(conn.entries)
        print(f"completed page of AD Users. Total Users collected is {len(ad_result)}")
        cookie = conn.result['controls']['1.2.840.113556.1.4.319']['value']['cookie']
        while cookie:
            conn.search(
                search_base= SearchBase,
                search_filter='(&(objectClass=user)(memberof:1.2.840.113556.1.4.1941:={}){})'.format(ad_group,AD_Filter),
                search_scope=SUBTREE,
                attributes = ['objectClass', 'userAccountControl', 'sAMAccountName', 'name', 'mail'],
                paged_size = page,
                paged_cookie = cookie)
            ad_result.extend(conn.entries)
            print(f"completed page of AD Users. Total Users collected is {len(ad_result)}")
            cookie = conn.result['controls']['1.2.840.113556.1.4.319']['value']['cookie']
        conn.unbind()
        return ad_result
    except:
        log_msg = f"Unable to reach server {server_name}"
        logging.error(log_msg)
        print(log_msg)
        print("script exiting....")
        raise SystemExit
    
# XIQ API Functions
def getAccessToken(XIQ_username, XIQ_password):
    url = URL + "/login"
    payload = json.dumps({"username": XIQ_username, "password": XIQ_password})
    response = requests.post(url, headers=headers, data=payload)
    if response is None:
        log_msg = "ERROR: Not able to login into ExtremeCloudIQ - no response!"
        logging.error(log_msg)
        print(log_msg)
        print("script exiting....")
        raise SystemExit
    if response.status_code != 200:
        log_msg = f"Error getting access token - HTTP Status Code: {str(response.status_code)}"
        logging.error(f"{log_msg}")
        logging.warning(f"\t\t{response.json()}")
        print(log_msg)
        print("script exiting....")
        raise SystemExit
    data = response.json()  
    if "access_token" in data:
        #print("Logged in and Got access token: " + data["access_token"])
        headers["Authorization"] = "Bearer " + data["access_token"]
        return 0

    else:
        log_msg = "Unknown Error: Unable to gain access token"
        logging.warning(log_msg)
        logging.warning(f"\t\t{data}")
        print(log_msg)
        print("script exiting....")
        raise SystemExit

def retrieveExistingUsers():
    page = 1
    pageCount = 1
    firstCall = True
    xiq_users = []
    while page <= pageCount:
        url = URL + "/users?page=" + str(page) + "&limit=" + str(pageSize)

        # Get the next page of the users
        response = requests.get(url, headers=headers, verify = True)
        if response is None:
            log_msg = "Error retrieving users from XIQ - no response!"
            logging.error(log_msg)
            raise TypeError(log_msg)
        elif response.status_code != 200:
            log_msg = f"Error retrieving users from XIQ - HTTP Status Code: {str(response.status_code)}"
            logging.error(log_msg)
            logging.warning(f"\t\t{response.json()}")
            raise TypeError(log_msg)
        rawList = response.json()
        xiq_users = xiq_users + rawList['data']
        if firstCall == True:
            pageCount = rawList['total_pages']
        print(f"completed page {page} of {rawList['total_pages']} collecting Users")
        page = rawList['page'] + 1 
    return xiq_users

def createUser(name,email):
    url = URL + "/users"
    payload = json.dumps({
  "login_name": email,
  "display_name": name,
  "idle_timeout": idle_timeout,
  "user_role": "ADMINISTRATOR",
  "location_ids": [],
  "access_scope": 0,
  "viq_access_control": 0
})
    response = requests.post(url, headers=headers, data=payload, verify=True)
    if response is None:
        log_msg = "Error adding user - no response!"
        logging.error(log_msg)
        raise TypeError(log_msg)
    elif response.status_code != 201:
        log_msg = f"Error adding user {name} - HTTP Status Code: {str(response.status_code)}"
        logging.error(log_msg)
        logging.warning(f"\t\t{response.json()}")
        raise TypeError(log_msg)
    elif response.status_code ==201:
        logging.info(f"successfully created user {name}")
        print(f"successfully created user {name}")
        return True

# login function
def login():
    ## Login 
    XIQ_username = input('Email: ')
    XIQ_password = getpass.getpass('Password: ')
    if XIQ_username and XIQ_password:
        getAccessToken(XIQ_username=XIQ_username, XIQ_password=XIQ_password)
    else:
        print("username or password was not entered")
        print("script exiting....")
        raise SystemExit
    print(f"User {XIQ_username} logged in")
    time.sleep(2)


# Main Program
def main():

    logging.info("Starting Account User Import")
    # log into XIQ
    if not XIQ_API_token:
        print('Enter your XIQ login credentials for the account')
        login()
        logging.info("Logged in with credentials")
    else:
        headers["Authorization"] = "Bearer " + XIQ_API_token
        logging.info("Authentication using provided token")

    # Collect existing users from XIQ
    existing_users = []
    try:
        existing_users += retrieveExistingUsers()
    except TypeError as e:
        print(e)
        print("script exiting....")
        # not having existing_users will break later line - if not any(d['name'] == name for d in existing_users):
        raise SystemExit
    except:
        log_msg = ("Unknown Error: Failed to retrieve users from XIQ")
        logging.error(log_msg)
        print(log_msg)
        print("script exiting....")
        # not having existing_users will break later line - if not any(d['name'] == name for d in existing_users):
        raise SystemExit
    
    log_msg = ("Successfully parsed " + str(len(existing_users)) + " XIQ users")
    logging.info(log_msg)
    print(f"{log_msg}\n")

    # Collect LDAP Users
    ldap_users = {}
    ldap_capture_success = True
    ad_result = retrieveADUsers(distinguished_name)
    for ldap_entry in ad_result:
        if str(ldap_entry.name) not in ldap_users:
            try:
                ldap_users[str(ldap_entry.name)] = {
                    "userAccountControl": str(ldap_entry.userAccountControl),
                    "email": str(ldap_entry.mail),
                    "username": str(ldap_entry.sAMAccountName),
                }
            except:
                log_msg = (f"Unexpected error: {sys.exc_info()[0]}")
                logging.error(log_msg)
                print(log_msg)
                logging.warning("User info was not captured from Active Directory")
                logging.warning(f"{ldap_entry}")
                # not having users will break later line - for name, details in ldap_users.items():
                ldap_capture_success = False
                continue
        else:
            logging.error(f"User {ldap_entry.name} has multiple entries. This entry will not be added to PPSK")
            logging.warning(f"{ldap_entry}")

    log_msg = "Successfully parsed " + str(len(ldap_users)) + " LDAP users"
    logging.info(log_msg)
    print(f"{log_msg}\n")

    # Create Admin Users
    ldap_disabled = []
    for name, details in ldap_users.items():
        user_created = False
        if details['email'] == '[]':
            log_msg = (f"User {name} doesn't have an email set and will not be created in xiq")
            logging.warning(log_msg)
            print(log_msg)
            continue
        if not any(d['login_name'] == details["email"] for d in existing_users) and not any(d == details['userAccountControl'] for d in ldap_disable_codes):
            try:
                user_created = createUser(name, details["email"])
            except TypeError as e:
                log_msg = f"failed to create {name}: {e}"
                logging.error(log_msg)
                print(log_msg)
            except:
                log_msg = f"Unknown Error: Failed to create user {name} - {details['email']}"
                logging.error(log_msg)
                print(log_msg)
            

        elif any(d == details['userAccountControl'] for d in ldap_disable_codes):
            ldap_disabled.append(name) 

if __name__ == '__main__':
	main()