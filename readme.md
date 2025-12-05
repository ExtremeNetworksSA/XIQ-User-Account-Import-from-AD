# XIQ User Account Import from AD
##### XIQ_user_account_import_from_AD.py

_The software is provided as-is and [Extreme Networks](http://www.extremenetworks.com/) has no obligation to provide maintenance, support, updates, enhancements, or modifications. Any support provided by [Extreme Networks](http://www.extremenetworks.com/) is at its sole discretion._

_Issues and/or bug fixes may be reported on in the Issues for this repository._

### <span style="color:purple">Purpose</span>
This script will collect all users in the Active Directory Group and create any missing users in the VIQ. 
### <span style="color:purple">Information</span>
The script will check for existing users with the same email address. 
## <span style="color:purple">Setting up the script</span>
In the Global variables section at the top of the script, update the Active Directory Information
```
# Global Variables - ADD CORRECT VALUES
server_name = "enter the server name/ IP"
domain_name = "enter the domain name"
user_name = "enter AD username"
password = " enter AD password"
distinguished_name = "Enter Distinguished Name string"
```
> For the **server_name** enter the ip address or FQDN on the Active Directory Server
> For the **distinguished_name** enter the full distinguished name of the Active Directory Group

Completed Global Variables should look like below.

```
server_name = "DADOH-DC.SmithHome.local"
domain_name = "SMITHHOME.local"
user_name = "Administrator"
password = "Password123"
distinguished_name = "CN=Staff_User,CN=Users,DC=SmithHome,DC=local"
```

## <span style="color:purple">Running the script</span>
open the terminal to the location of the script and run this command.

```
python XIQ_user_account_import_from_AD.py
```
After the first time running the script, a log file will be created. **XIQ-User-import.log**. Additional runs of the script will append to this file.
## <span style="color:purple">requirements</span>
There are additional modules that need to be installed in order for this script to function. They are listed in the requirements.txt file and can be installed with the command 'pip install -r requirements.txt' if using pip.