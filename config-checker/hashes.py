from enum import Enum

# Checking: sudoers, bashrc, users, groups, firewall configs, add more if needed

    
class Hashes: 

    class Init_Hashes(Enum): 
        SUDOERS
        BASHRC
        USERS
        GROUPS
        FIREWALL

        def __init__(self, sudoers, bashrc, users, groups, firewall): 
        this.SUDOERS = sudoers
        this.BASHRC = bashrc 
        this.USERS = users 
        this.GROUPS = groups 
        this.FIREWALL = firewall
            
    class New_Hashes(Enum): 
        SUDOERS
        BASHRC
        USERS
        GROUPS
        FIREWALL

        def __init__(self, sudoers, bashrc, users, groups, firewall): 
            this.SUDOERS = sudoers
            this.BASHRC = bashrc 
            this.USERS = users 
            this.GROUPS = groups 
            this.FIREWALL = firewall


    def Check_Hashes(init, new): 
        if init == new: 
            return True
        else: 
            return False




'''
Use Example: 

Hashes.Init_Hashes(put hashes here)
Hashes.New_Hashes(put hashes here)
changed = Hashes.Check_Hashes(Init_Hashes.SUDOERS, New_Hashes.SUDOERS)
'''
