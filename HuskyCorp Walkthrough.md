# Xintra's Husky Corp Lab Walkthrough

A walkthrough to figuring out an end-to-end cloud compromise of a Hospitality chain by Midnight Blizzard. </br> This lab is an emulation of the tactics the group uses in its campaign against MS Azure and Entra ID components. 
Opted to read into the MS blog that inspired the lab [here](https://www.microsoft.com/en-us/security/blog/2024/01/25/midnight-blizzard-guidance-for-responders-on-nation-state-attack/)

## Section 1: Understanding the network

![image](network_images/01_whole_network_view.png)

One assumption to work with here, is that most of the logs that we're exploring in this one, is a ton of application and cloud ones. Unlike most of the labs solved thus far, there's not going to be obvious event codes (Sysmon) or events to work with. Rather, we're probably going to need to look into API abuse, misconfiguration exploits, along the cloud's control pane. 

Besides, clouds are, in a more simplistic term, a huge distributed computer across tons of data centers. However, the Husky Corp environment is not cloud only - It's a hybrid environment. As it's a hospitality chain, some hardware, like a Mail Server exchange, or a Domain Controller server would be needed to manage businesss activity. Logs wise, we could be dealing with Entra and Active Directory stuff.

Let's now have a deeper look at each area of the network. 

### Section 1a: Azure Tenancy 
Let's first take a look into the Azure Tenancy portion, its role and inspect the services that are within it. 

![image](network_images/02_azure_tenancy_portion.png)

So, here's one thing to note: we're dealing with a tenant here. That is a dedicated instance of MS Entra ID for the HuskyCorp.net domain. It's meant to act as a secure or controlled environment for resources of an organisation, and comprises of all the resources and services that the organisation will use in Azure. And to this HuskyCorp.net instance, there's Entra ID, Exchange Online, MS Sentinel, Log Analytics Workspace and Azure Blob. 

Entra ID can be thought of as an Identity Provider, something like a serverless Active Directory. Azure, would be seen as Cloud-as-a-Service (the need for VMs, storage). Inside Azure, for every resource possible, there would be two types of logs: one is a management layer log and the other is the resource layer log. 

### Section 1b: Husky Office Local Area Network 

![image](network_images/04_LocalAreaNetwk.png)

Here, we can see a similar setup to previous labs - behind the firewall (HUSKY-FW-01), our Domain Controller (HUSKY-DC-01), the Microsoft Exchange server (HUSKY-EX-01), and a corporate device (HUSKY-PC-01). The relevant IP ranges for the wide area network and the firewall is something to take note of. 

### Section 1c: Logs that are issued for the incident

Based on the scoping note of the incident, these are the logs that have been issued:

![image](network_images/03_log_types.png)

Using the same analogy from above, of how every cloud resource in Azure will have 2 types of logs: either management or resource layer level. Management layer will cover the creation of the resources, changes in its permissions, configuration statuses. As for Resource layer, that is often termed as diagnostics. These describe who had accessed the files, and its sizes, and such. 

To understand each of them better, I've attempted a one-liner, and where it can help in solving out the lab. Some of the supporting resources for these are:
1. https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/usage  
2. https://docs.azure.cn/en-us/entra/identity/monitoring-health/concept-managed-identity-sign-ins
3. For usagelogs: https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/usage
4. For Azure Storage Account Logs and its types: https://charbelnemnom.com/monitor-azure-storage-account-with-sentinel/#goog_rewarded and https://k21academy.com/azure-cloud/azure-storage-account/#elementor-toc__heading-anchor-2:~:text=storage%2C%20Disk%20storage-,3.%20Azure%20Storage%20Services,-The%20basis%20of 
5. For Key Vault Diagnostics: https://learn.microsoft.com/en-us/azure/key-vault/general/logging?tabs=Vault#interpret-your-key-vault-logs
6. For Graph API: https://www.youtube.com/watch?v=fAI3wUaPDxk and the potential endpoints to look into https://learn.microsoft.com/en-us/graph/overview


| Kibana Index | Where it could help |
| --- | --- |
| aaddiagnosticslogging | The Key Vault is a managed service for securing sensitive info - smth like a secure storage service for keys, secrets, and certs. |
| aadmanagedidentitiessigninlogs |  Sign-ins which were performed by resources that have their secrets managed by Azure to simplify credential management  |
| aadnoninteractivesigninlogs | Sign-ins done on behalf of a user, performed by client app or OS components. Doesn't need the user to issue an authentication factor. Entra ID recognises when the user's token needs to be refreshed, and does this behind the scenes, without interrupting a user session.  |
| aadriskysuers |  Flags up user accounts that might not have a strong security health. Typically happens when multiple individual risk signals aggregate, or when severe offline events indicate the account owner is no longer the only one with access.  |
| aadserviceprincipalsigninlogs | Sign-ins done by non-user accounts (apps, services) - these guys provide their own credentials like a cert or secret. |
| aaduserriskevents | Logs all the instances an account's identity or credentials might be compromised. |
| azureauditlogs | Records system activity records/changes inside identity tenant (user creation, deletion, password changes) |  
| azuresigninlogs | Logs all of the Azure tenant's sign-ins for compliance purposes |  
| huskyactivitylogs | For Azure Storage Account - essentially, cloud storage is needed to build scalable, resilient apps. Accounts that handle these are to belong to legitimate users. Operations like "list storage account keys", "regenerate account access keys", configuration changes would be monitored more strictly. And there are three varieties of this log type  |
| storagebloblogs | Helps in storage and management of unstructured data at scale -- Text, Binary Data (photos, videos, documents) |
| storagefilelogs | Storing and accessing files that might need to be shared amongst many instances. |
| storageauditlogs | Stores key-values for structured data at scale. |
| microsoftgraphapilogs | An explainer on Graph is described [here](https://www.youtube.com/watch?v=fAI3wUaPDxk) and what [the logs mean](https://practical365.com/securing-microsoft-365-with-graph-activity-logs/). There are also potential endpoints to [look into](https://learn.microsoft.com/en-us/graph/overview) |  
| unifiedauditlogs | A repository that records user and admin activities across Microsoft services like Exchange Online, SharePoint, OneDrive, Microsoft Teams, and Microsoft Entra ID |
| usagelogs | Hourly usage data for each table in the workspace. |  

## Section 2: Lab Walkthrough

### Section 2a: MFA Enumeration & Spray
The lab begins with a hint that a password spray attack had happened against Husky Corp's user accounts, on 20th Apr 2024. The originating IP address for this attack was detected to be 103.216.220.45. Taking a look back on the rough interpretations of the log types we have: the subgroups to zoom into are AADRiskyEvents and AADRiskyUsers. Let's first take a look into AADRiskyUsers' table first. 

Across the entire lab duration, three records were part of this table:

![image](lab_images/01_risky_events_table.png)

There is a potential hint that there are two accounts that were flagged as potentially compromised accounts - one is lonnard@huskycorp.net and the other is skylar@huskycorporation.onmicrosoft.com. The rough timeframe of this compromised activity is between 20th Apr 2024, 22:44:28 to 21st Apr 2024, 12:11:22. 

However, this table does not confirm that this suspicious activity had come from the specific IP address. Let's now pivot out of this table, and inspect all the sign-ins that happened inside azuresigninlogs, say from 20th Apr 2024, 00:00:00 to 21st Apr 2024, 02:00:00, and ensuring the IP address the sign-ins originate from is the suspicious IP. 

When narrowed down to the suspicious IP, there is an onslaught of logs from various accounts that have had sign-in activity occur. Amongst them all, the field that can give better distinction on which account(s) had their passwords guessed correctly is the codes inside the ResultType column. 

![image](lab_images/02_potential_password_spray.png)

When cross-referring the [codes' meanings here](https://learn.microsoft.com/en-us/entra/identity-platform/reference-error-codes), and the rough timing, the activity around Skylar's activity is of the code 530035 - which means it was deemed unsafe due to default policies. So while her account's activity was logged in the other Risk tables, it is not a guarantee that the Threat Actor guessed her account's password correctly with the spray attack. 

While digging deeper into the other codes, there is one that might match a correct credential guess from a spray attack. 

![image](lab_images/03_meaning_of_bad_device_code.png)

It is the logs with the code 50131 that might be what we're looking for. 50131 means there's a device that had the correct login credentials. But its state seems to be lacking the necessary standards it needs to access the HuskyCorp's resources. Based on the logs found, there are two accounts that likely had their passwords guessed correctly for: lonnard@huskycorp.net and ashlee@huskycorp.net. 

![image](lab_images/04_accounts_with_creds_guessed.png)

### Section 2b: Authenticated Insider
Now, here's some potential data to work with: we know that lonnard@huskycorp.net's account had its credentials correctly guessed at about Apr 20 2024, 22:32:56 and the other account, ashlee@huskycorp.net's was guessed at Apr 20 2024, 22:24:57 or so. Therefore, it's from this point on, in the attack timeline, that as an authenticated user, more logs might have been generated as part of the attacker's activity. 

There is an increase in the number of Graph API calls, so that would mean pivoting into the `microsoftgraphapilogs` table, to see that activity. As a cut off point, let's say we're going to review the calls made that started from the compromise of Ashlee's huskycorp account. 

When navigating to that timestamp, we see a huge onslaught of requests that were made to the GraphAPI endpoints, and its UserAgent is the value `azurehound/v2.1.8`. That warranted further digging, so this [blog](https://blog.cyberdesserts.com/what-is-azurehound/) came in clutch to understand it better. The crucial distinction here is that since Microsoft Graph and Azure REST APIs are publicly accessible by design, a valid token from any external IP address is sufficent to do some enumeration. 

![image](lab_images/05_azurehound_requests.png)

When narrowing the requests made with azurehound/v2.1.8, the UserID in question for all the requests have been: `4a98a2b3-86bb-4d07-a6df-f6a5c9333de3`. When bringing it back to the previous table of "azuresigninlogs", it belongs to Lonnard's account. 

![image](lab_images/06_lonnard_userid.png)

Therefore, we can assume the attacker got a foothold with Lonnard's account, and conducted their recon on the Azure resources. The lab hints that one of the items to look up were mailbox settings. When referring back to this [source](https://learn.microsoft.com/en-us/graph/overview), that shares the endpoints for finding [mail related endpoints](https://learn.microsoft.com/en-us/graph/api/resources/mail-api-overview?view=graph-rest-1.0), we can see that there is one resource called "mailboxSettings" that might come in handy.

After some manipulation of the ELK search parameter, the term that gave the most promising results was: `RequestUri: *mail*Settings`. 

![image](lab_images/07_mailbox_from_5_IPs.png)

Here, we can see 5 distinct IP addresses attempt to look up the mailbox settings. And these were done outside of Lonnard's account and the azurehound lookup requests we've seen prior. 

In fact, the final mailbox request was done with a whole other UserID - `b0e6f074-a5c7-4be3-9521-24f2d47f9584`. Pivoting back to the azuresigninlogs, this UserId belongs to "lina@huskycorporation.onmicrosoft.com". Does this mean we have one other user from the company compromised? If not the password spray attack way, was something else used?
Based on the logs visible, we know that Lina's account was used to search her own settings (the /me/mailBoxSettings URI). As for the rest, that's something else to find out in time. 

### Section 2c: OAuth Abuse & BEC
Moving forward in the lab, an OAuth App was added into the huskycorp tenant. As a starting point, the first log table to look into for this activity, would seem to be `azureauditlogs`. 

When inspecting the earliest log, and some of its field values, we're seeing some activity that points to adding in a custom crafted OAuth application. 

![image](lab_images/08_risky_app_name.png)

As a first log, on April 20, 2024, 22:43:49, the application called Calendar-Sync was initiated by Lonnard. The ResultReason field shows an interesting value too - 'Microsoft.Online.Security.UserContentBlockedForRiskyAppsException'. When looking up this value, this gets published when the application has some kind of risk associated with it. 

Interesting.. so how did Lonnard get his hands on this application in the first place? let's pivot out and take a look at the Triage Images. Interestingly enough, Lonnard's mailbox is part of the triage evidence, and within it, there's a .eml file titled "_ACTION REQUIRED_Accept.... Calendar Utility.eml"

![image](lab_images/09_email_received.png)

When inspecting it deeper inside Notepad++, the sender of it is a gmail address:

![image](lab_images/10_gmail_phisher_address.png)

Interesting, so a gmail address had tried to send in a phishing email at 22:41:15, April 20, 2024, to try and get Lonnard to approve of it... but as per the Azure Audit Logs, his attempt to give consent to the application hadn't worked. 

When going back to the previous table of azureauditlogs, we can see that Skylar's account did a string of activity before once again, trying to give consent to the Calendar-Sync application. Only this time, it worked when it was done under her name. 

![image](lab_images/11_skylar_granting_access.png)

Let's see if more details about this Calendar-Sync application can be found within the same Azure Audit Logs. When inspecting amongst the four associated logs of Skylar, the one with the ActivityDisplayName value of "Add delegated permission grant", shows more detail of the MicrosoftGraph Permissions that are provided via Calendar-Sync app. 

It is in the newValue key of "DelegatedPermissionGrant.Scope". A total of 20 permissions are given there: 

![image](lab_images/12_delegated_permission_grant_scope.png)

The hosting address of the application is shown in this log group too. Once again, when zooming into the 4 logs of Skylar account's activity, it's in the one, just before the MicrosoftGraph permissions, can we see other details like its hosting address. 

![image](lab_images/13_appaddress_value.png)

This URL, `https://167.71.164.59/getaToken` - is called the AppAddress: this is valuable to monitor as it tracks changes when an administrator updates or adds an application's redirect URL. 

Next, the lab hints that the Threat Actor had been keen to get their hands on some files. Given the Microsoft Suite, this might mean downloading files from OneDrive or Sharepoint. Across the log types written out above, the log table to pivot into would be the `unifiedauditlogs`. When navigating there, and narrowing the logs specifically under the "Calendar-Sync", all of the operations tied to this subset, are all file downloads. When looking up the unique filenames in the field stats, do we see the threat actor successfully download 10 unique files. 

![image](lab_images/14_files_downloaded.png)

The lab also goes on to mention, that some mailbox rules were modified. That would mean, we're looking for some "POST" request done to a graph[.]microsoft URI. Going back to the "microsoftgraphapi" logs table, we can see 202 events associated with that action. To narrow it further, we need to assume that it was done once again via the Calendar-Sync app. That app's ID is: "6391201a-a141-4c0e-a4e0-cda2e99a5c3f". When narrowed to that, the resulting logs indicate the mail URI that had its rules modified. 

![image](lab_images/15_mailbox_URI.png)

This POST request to the messageRules URI happened on April 20, 2024, 22:57:45. When inspecting this log further, the status code to this POST request is a "201" - the Graph API server has "created" something new with this request. But when looking at the fields deeper, we cannot find the content of this post request. 

In order to correlate back to this log, another field to make use of, is this request's ID: `176f987d-645b-4a48-865d-f27ddde355a1`.

![image](lab_images/16_request_id.png)

Pivoting back to the unifiedauditlogs table, with this Request ID's value, there is one record of the request being reflected. And within the raw values of the log, we can spot this "proton.me" email address. 

![image](lab_images/17_proton_email_address.png)

In addition, the Operation's name is also called "Auto-refresh Inbox", and it is a new rule altogether - not something native within Microsoft. _Something we might turn back to later_

### Section 2d: Internal Phish on Prem
At this stage, we can see there was quite a bit of activity done with Calendar-Sync, and with Lonnard's account. Let's see if anymore had happened with unifiedauditlogs. 

The lab shares that alongside the file downloads, a file upload had happened as well. Using the "site_url" and "operation" columns, there is a "FileUploaded" event that originated from the IP address 146.70.196.180. 

![image](lab_images/18_file_uploaded.png)

The filename being ~tmpD6_NewDocument.html, is something to bear in mind. If it typically begins with a "~tmp", this means that a temporary file was created by likely the Office 365 editor, while previewing the page. It is hard to tell whether it is a true *temporary* file or something named maliciously, and is perhaps a payload. 

A distinguishing factor to inspect, is the file size of this log. And true enough, the column `FileSizeBytes` indicates it's 0B in size. This is a significant clue to what is happening in the host machine from which this was being looked at. A filename, of "NewDocument.html", was opened in the machine, and confirms the existence of such a file that is sitting there in the machine. The question is now, how did this file land into the machine, and in which one?

![image](lab_images/19_temp_file_size_evidence.png)

Fair enough, when inspecting the Triage Images, there is an existence of a NewDocument.html that is inside the Downloads folder of Lonnard, within the machine name HUSKY-LP-01. 

![image](lab_images/20_triage_image_newdocument.png)

The question is now, how did this get downloaded? When inspecting the other triage images of the lab, we can see that Lonnard's Mailbox has been exported too.

![image](lab_images/21_emails_lonnard_mailbox.png)

When inspecting these inside Notepad++, and CyberChef, as they've indicated that the content is encoding in Base64. Taking the first email, "RE_FWD_FWD__URGENT...": we can see this as the content:

![image](lab_images/22_base64_removed_message_body.png)

At the top, there is a line indicating NewDocument.html - this is a strong indication that NewDocument.html had come in through this email, "RE: FWD: FWD: [URGENT] Company Redundancies". 

To see if anything else was done with NewDocument.html, there is a hint in the CopyLog.csv, around the same time, a "madapolam.zip", had come into the downloads of Lonnard's account. 

![image](lab_images/23_madapolam_and_its_content.png)

That zip, as it turns out, is a disc image file. After a simple copy to the Desktop of the VM, and Mounting it, this is the content within it: a DLL and a .docx shortcut:

![image](lab_images/24_content_of_zip.png)

In the case of the investigating VM, a mounted disc image, had taken on a "D:" drive letter. During the time of the infection, it would be useful to know what letter it got mounted to. 

When narrowing all the logs' view into `*madapolam.zip* or "*libcrypt_x32.dll*`, the log quickly shows that the current directory became as F:\ . This mounting had happened on April 20, 2024, 23:16:01. 

![image](lab_images/25_f_drive_spotted.png)

The lab hints that connections were seen, from this malicious dll, to others. In order to see this further, let's pivot back into the DLL and the shortcut from the zip file. When inspecting the properties of the .docx shortcut, we see this as the "Target": 

![image](lab_images/26_target_value_of_shortcut.png)

Its entire value is `C:\Windows\System32\cmd.exe /c rundll32.exe libcrypt_x32.dll,StartW` -- To open up the Windows Command prompt, and close it immediately. The command in question, starts from rundll32.exe ... StartW. A legitimate DLL of Windows, rundll32.exe, is having the malicious DLL, libcrypt_x32.dll, loaded, and asked to execute at a specific point, where a function of the libcrypt_x32.dll, "StartW", is there. 

In case network connections are meant to happen, there might be a need to look into logs, that involve rundll32.exe as well. Let's look inside a 10 min window, from the time the mounting had to happen, and within the WindowsEventLogs.

True enough, after 4 seconds, at 23:16:05, there was an attempt to reach out to an IP address, 167.71.168.227. 

![image](lab_images/27_ip_address_external.png)

### Section 2e: Office Apps

_Let's take stock of the events that have happened thus far_

Here's a rough table of all the events that have occurred so far.

| Date | Timestamp | Event |
| --- | --- | --- |
| 20 Apr 2024 | 22:24:57 | Password Spray Attack guesses ashlee's account creds | 
| 20 Apr 2024 | 22:32:56 | Password Spray Attack guesses lonnard's account creds | 
| 20 Apr 2024 | 22:41:15 | A Phishing Email was sent to Lonnard, to approve the crafted OAuth App, Calendar-Sync | 
| 20 Apr 2024 | 22:43:49 | The app, Calendar-Sync initiated; but Lonnard's consent attempt was not successful | 
| 20 Apr 2024 | 22:44:28 - 21 Apr 12:11:22 | Suspicious account activity was seen in Lonnard's and Skylar's account, as per AADRisk Tables| 
| 20 Apr 2024 | 22:46:01 | The app, Calendar-Sync, gets Skylar's consent attempt through, and 20 permissions granted |
| 20 Apr 2024 | 22:57:45 | Calendar-Sync app created a mailbox rule through Microsoft Graph API | 
| 20 Apr 2024 | 23:16:01 | madapolam.zip mounted, and its working directory identified as F:\ | 
| 20 Apr 2024 | 23:16:05 | Outbound connection attempt to an external IP address, shortly after the DLL execution | 

The lab proceeds to hint that some Office related processes have been dumped by the threat actor. This needed a bit of research to get comfortable with. 

This is quite a directed question. So why was this significant? Some research about this routed me to the following [blog](https://mrd0x.com/stealing-tokens-from-office-applications/) and [video](https://www.youtube.com/watch?v=OHKZkXC4Duw). 

_Writing my own summary of this tactic: </br>_
*Once a user enters their username, password, and then approves the MFA, Microsoft then issues the user an access token, which is literally a string that lets the user access the resource that they want to use. A threat actor normally goes after these tokens because if a token is compromised, and say the user resets their password, this token can still grant access to resources as the user, to the one who hijacked their token.*

*Meanwhile, even if the compromised user changes their password - this token doesn't expire the minute the password changes. It doesn't get nullified the second the password changes. The token the password change will impact is called the "Refresh Token". Why this design? The main thing this solves is from a Microsoft perspective: How is Microsoft going to recognize the license and the user tied to the Microsoft Suite Applications?*

*How does the design work? Each time a suite app is opened, be it Word, be it Powerpoint, be it Excel, appear to store and access these tokens in the memory space of their respective processes. So inside something like Excel.exe or Powerpoint.exe, tokens are sitting inside there, and getting accessed for whatever work.* 

Based on the resources gathered, the dumps that are mentioned here are memory dumps of these Office Apps' executables. So if that's the case, these would be .dmp files. With that as the case, then in ELK, the events to look for are file creation events (where the event.code == 11), and file names will have a file extension of .dmp. 

With this as a starting point, let's look up logs with a *dmp created. 

![image](lab_images/28_dumpfile_creations.png)

A total of 5 apps' were targeted to make the .dmp files - Excel, OneDrive, OneNote, WinWord, and Powerpoint. All of these were created from 23:27:49 to 23:28:46 on Apr 20 2024. After that, they were all channeled and sitting inside "C:\Users\Lonnard.HUSKYCORP\AppData\Roaming\Microsoft\Windows\Themes\dump\*". 

### Section 2f: Pass the PRT
Here, the lab focuses on an inbuilt Windows executable, that is commonly used for checking if a host is Entra ID joined. When looking up what it can potentially be on the internet, one result is "dsregcmd.exe". If it had to be run on a host, then the log that would've captured this check, would be in the WindowsEventLogs tab of the ELK logs. 

When looking up dsregcmd.exe in the Windows Event logs, the first instance that happens, is a child process of the initial .docx's process in the earlier section. 

![image](lab_images/29_childprocess_of_docx.png)

As a child process of the initial malicious process, we can see that its CommandLine value is "dsregcmd.exe /status" - this search was done on Apr 20, 2024, 23:55:14. One thing to take note of is the respective process IDs for these processes. The original malicious process, from the docx shortcut, is 10020, and the child process of the dsregcmd status check, is 11624. 

It would be useful to know if more child processes were spawned from the docx shortcut process. To recap, its full command is `C:\Windows\System32\cmd.exe /c rundll32.exe libcrypt_x32.dll,StartW`. Across the whole command, we can see that libcrypt_x32.dll is the evil DLL that got imported into the system. Let's first look up logs that might have this value in its fields. 

![image](lab_images/30_libcrypt_child_processes.png)

From the results, we can see that many child processes were spawned from 10020. Their process IDs include 1668, 3872, 5944, 10772, 11544, 11624. If the threat actor were interested in completing more tasks, it should've happened after the "dsregcmd.exe /status" event. When taking that into account, the child process IDs to search against are: 1668, 3872, 5944, 10722, 11624 - the relevant processes that took place after the host was checked if it was Entra ID joined. 

From these set of child processes, let's see if any more that spawned from these for further malicious activity. 

With a rough query, there is an interesting event that involved the use of BrowserCore. 

![image](lab_images/31_browsercore_process.png)

BrowserCore is a bridge that acts between the device's browser and Windows Authentication components. Legitimately used in Single-Sign-On, and an attacker can abuse this mechanism to request a PRT-backed authentication cookie outside the normal browser sign-in flow. There's a strong chance this was used for a Primary Refresh Token theft. 

### Section 2g: Managed Identity Abuse
Husky Corp also suspect an Azure resource, a Linux-based Azure Virtual Machine (VM), has been compromised also. Based on the triage image evidence of the VM, the folder that kept logs of connections into the VM is the directory of `[root]/var/log`. When looking up the term "login", there is a section of logs that are critical in finding out if any had come from a fully new IP address.

![image](lab_images/32_accepted_publickey.png)

The phrase "Accepted publickey for azureuser" has been seen extensively for IP addresses like 67.241.3.109 and 203.117.154.201, and seen very newly for 169.150.196.39. That is the uncommon IP address, given how it has never appeared before in the earlier logs. The rough timing these logins were seen was on Apr 21, 2024, 00:50:36 to 00:58:21. 

Keeping this IP address in mind, it would be useful to know what was done in the VM. The most relevant logs for seeing activity within the VM, is inside the "aadmanagedidentitiessigninlogs". 

![image](lab_images/33_distinct_resources_checkedout.png)

In that timeframe seen from the VM logs, the three services that were looked into were Azure Key Vault, Windows Azure Service Mgment API, Microsoft Graph. 
The artifacts inside HuskyVM's image can show evidence of a threat actor attempting to interact with resources. When looking into other areas of the triage image, we can see the bash history. 

![image](lab_images/34_azcommands.png)

Here, we can see a list of commands for seeing the list of all Azure Key Vaults in the current subscription, and subsequently, a command where a secret, called "SecretKey" within the HuskyKey vault, is downloaded into a file on disk, "tmp.x11-lock". 

Furthermore, in order to check the timestamps of when these commands were executed, that is part of the `[root]/home/azureuser/.azure/commands` directory. And there, we can see a "keyvault secret set" command that was done on 21st Apr, 2024, 00:57:16. 

![image](lab_images/35_command_secretset.png)

### Section 2h: Cloud Admin & Service Principal
This next phase, brings us back to another account that had its password correctly guessed in the spray attack from earlier. In Section 2a, the malicious IP address in question was 103.216.220.45, and based on having the event code 50131, 2 accounts came under scrutiny - lonnard@huskycorp.net and ashlee@huskycorp.net. 

When looking up logs that were associated with Ashlee's credential, and operations her account has done, there is evidence of an application, with an ID of "4f48083d-9862-46cf-991a-d78c9d747fb3" - being made an owner, and having a password added in to the application. 

### Section 2i: Entra ID Backdoor
If an attacker had managed to compromise a user with a lot of privileges, then there's potential for them to add in malicious domains that can be part of the Husky Corp tenant. 

![image](lab_images/37_unknown_domain_addition.png)

In this case, the domain, "huskyhelpdesk.store" was added into the tenant, as a means to maintain persistance. To see further details, let's narrow the view to that domain alone. 

At the time stamp, 01:28:50 on Apr 21, 2024 - we can see the Issuer URI that was used in this backdoor. 

![image](lab_images/38_issuer_uri.png)

Earlier, there was some spotted activity under Lina's account, from section 2b:

![image](lab_images/07_mailbox_from_5_IPs.png)

We know the account ID tied to her is `b0e6f074-a5c7-4be3-9521-24f2d47f9584` - And as per azuresigninlogs, her email is lina@huskycorporation.onmicrosoft.com. In order to see what was looked up under Lina's name, the next thing to do is to pivot into unifiedauditlogs, and inspect the logs that were captured under her credential. 

It took a while to understand what was happening, but after a successful login under her name, we see new operations such as "Get-ComplianceCase", "New-ComplianceCase" and a "CaseAdded" operation. 

![image](lab_images/39_salary_inspection.png)

As per that corresponding logs, we see that the term also became part of a cmdlet. 

![image](lab_images/40_salary_cmdlet.png)

When seen deeper, there's a truer call for a search to happen, and its full command is seen at 01:34:17, of Apr 21, 2024. 

![image](lab_images/41_full_search_done.png)

When looking up online, on what these unified audit logs' terms can mean, they are related to eDiscovery - an M365 solution to search, collect, review electronic information for legal and investigative purposes. These need admin level privileges, and from the looks of the search structure and cmdlet - there's an interest to get internal information about employee salaries. 

### Section 2j: Storage Account Abuse
The lab goes on to hint, that one of the abused accounts: Either Lonnard's, Skylar's, Lina's or Ashlee's - might have played a part in listing the account keys to a storage account called "hsdocs". To see activity within storage accounts, in Azure, that will fall under the "huskyactivitylogs". 

Amongst the logs visible, and the Resource field, that activity is tied to Skylar's account. 

![image](lab_images/42_hsdocs_activity.png)

It was hard to make sense of this activity, and what it can tie to, but this [other description helped a ton](https://bri5ee.sh/blue%20team/2025/04/07/xintra-apt-emulation-lab-husky-corp.html#phase-10-storage-account-abuse). 

That pictorial description, and likening an account to a drive, a container to folders/directories, and blobs to files helped a ton. 

It therefore, makes sense, that inside the storage account "hsdocs", there's probably files (blobs) in them that are of interest to the threat actor. 

To access such storage accounts, there is a key needed as well - the name "hsdocs" is not sufficient. However, amongst the 16 logs of huskyactivitylogs, no log here explicitly states the key value. It just found a record that under Skylar's name, the keys of that storage account was listed. 

Therefore, to try and see potential blob activity of "hsdocs", it would be useful to go into the global view of all possible logs having "hsdocs", and blob commands in them. With a rough search of ("hsdocs" AND (*Blob* OR *blob*)), the view got narrowed to roughly 26 logs. 

And amongst the logs, there's a field called "AuthenticationHash" - that gives a hint of the key needed to inspect the account's blob storage. 

![image](lab_images/43_keys_used.png)

Furthermore, in the following logs below, the same field goes on to have a key and a SASSignature. SAS means Shared Access Signature, and it provides secure, time-limited and permission controlled access to Azure Storage resources. As it's time-limited, it is possible to find its expiry date, in the URI of the blob the attacker attempts to access with that signature. 

In the URI value, of the event.original column, the expiry is seen with a "se" parameter. 

![image](lab_images/44_signature_expiry.png). 

As per what's visible, its expiry is on May 21st, 2024. 

### Section 2k: Skeleton Key

As Husky Corporation has a Domain Controller, it is often a common target for attackers to use to move laterally. To see if anything interesting happened in HUSKY-DC-01, the best logs that can assist with this are the WindowsEventLogs. 

After narrowing the host name field to contain DC-01, and ensuring that the log did have a CommandLine field that was not empty, it had helped narrow down the view of the logs to nearly 700+ hits. 

To narrow it further, some logs had commands that followed this template as the ParentCommandLine or in the CommandLine: 
`cmd.exe /Q /c <some command> 1> \\127.0.0.1\ADMIN$\__1713659053.1964567 2>&1`. 

This command template, follows Impacket's framework. In particular, this suite of tools from Impacket, is to help in interacting with Windows and Active Directory environments. When narrowing the 700+ hits to have this command template, the hits are further narrowed to 61 hits. 

![image](lab_images/45_earlier_instances_of_impacket.png)

The earlier instances of Impacket commands, have wmiprvse.exe in its ParentCommandLine often. When looking up this format, a 13Cubed resource showed that its under the [wmiexec.py script](https://cdn.13cubed.com/downloads/impacket_exec_commands_cheat_sheet.pdf).

When looking back at the narrowed view of the 61 events, there were events that had powershell as its command line value. Amongst the events visible, there is one event, where the CommandLine is simply "powershell.exe", amongst the rest that have very elaborate commands, with powershell integrated in within them. 

![image](lab_images/46_powershell_lone_event.png)

Because after that particular command, more powershell commands, with these flags: (-NoP = No Profile, -NonI = Non-Interactive, -W Hidden = Hidden Window, -Exec Bypass = Execution Policy Bypass), are seen, along with a massive Encoded string at the back. Interestingly, its value is "JABQAHIAbwBnAHIAZQBzAHMAUAByAGUAZgBlAHIAZQBuAGMAZQA9ACIAUwBpAGwAZQBuAHQAbAB5AEMAbwBuAHQAaQBuAHUAZQAiADsAbABzAA==", which is `$ProgressPreference="SilentlyContinue";ls` from Base64. 

Let's therefore, try and see, what other powershell processes might have occurred, with this as a parent process. In this instance, rather than go the process ID route, having ParentCommandLine: *powershell.exe* can be quicker in getting us results. 

We do see the same encoded command from above, and a new command that was not seen until now - a DLL injection!

![image](lab_images/47_ptaspy_injection.png)

When looking up the target process with that particular ID, 9016, it had appeared to be "BfeToolWin8.exe" 

![image](lab_images/48_bfetoolwin8_exe.png)

This is worth deep diving into because of the target process's background. There is a second half of attributes this process has, that will be useful in investigating deeper into:

![image](lab_images/49_bfetoolwin8_partTwo.png)

First, BfeToolWin8 - this, from the looks of its parent attributes, was launched by Azure Guest Agent. Plus, it was running under a "SYSTEM" account. This DLL injection of PTASpy.dll, happened into a System-level process. 

### Section 2l: Disabling Logs

Lastly, there had been an attempt to disable the Unified Audit Logs. When looking up the command that is normally used to ensure this action is successful, "Set-AdminAuditLogConfig" is seen as the first portion. With a simple look up of that command in ELK, only one account from Husky Corporation was seen to have attempted this action on Apr 22, 2024. 

![image](lab_images/50_delphine_log_disable.png)