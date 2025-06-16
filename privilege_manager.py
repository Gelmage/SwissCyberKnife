import os
import pwd
import grp
import logging
from typing import Optional, Tuple

logger = logging.getLogger('PrivilegeManager')

class PrivilegeManager:
    """Manages application privileges and security context"""
    
    @staticmethod
    def get_current_privileges() -> Tuple[int, int]:
        """
        Get current user and group IDs.
        
        Returns:
            Tuple of (uid, gid)
        """
        return os.getuid(), os.getgid()
    
    @staticmethod
    def is_running_as_root() -> bool:
        """
        Check if the application is running as root.
        
        Returns:
            True if running as root, False otherwise
        """
        return os.getuid() == 0
    
    @staticmethod
    def drop_privileges(user: str = 'nobody') -> bool:
        """
        Drop privileges to specified user.
        
        Args:
            user: Username to drop privileges to (default: 'nobody')
            
        Returns:
            True if privileges were dropped successfully, False otherwise
        """
        try:
            if not PrivilegeManager.is_running_as_root():
                logger.warning("Not running as root, cannot drop privileges")
                return False
                
            # Get user and group info
            try:
                user_info = pwd.getpwnam(user)
                group_info = grp.getgrnam(user)
            except KeyError:
                logger.error(f"User or group '{user}' not found")
                return False
                
            # Drop group privileges first
            os.setgid(group_info.gr_gid)
            
            # Drop user privileges
            os.setuid(user_info.pw_uid)
            
            # Verify privileges were dropped
            if os.getuid() != user_info.pw_uid or os.getgid() != group_info.gr_gid:
                logger.error("Failed to drop privileges")
                return False
                
            logger.info(f"Successfully dropped privileges to {user}")
            return True
            
        except Exception as e:
            logger.error(f"Error dropping privileges: {str(e)}")
            return False
    
    @staticmethod
    def restore_privileges() -> bool:
        """
        Restore root privileges if possible.
        
        Returns:
            True if privileges were restored successfully, False otherwise
        """
        try:
            if PrivilegeManager.is_running_as_root():
                logger.warning("Already running as root")
                return True
                
            # Try to restore root privileges
            os.setuid(0)
            os.setgid(0)
            
            # Verify privileges were restored
            if not PrivilegeManager.is_running_as_root():
                logger.error("Failed to restore privileges")
                return False
                
            logger.info("Successfully restored root privileges")
            return True
            
        except Exception as e:
            logger.error(f"Error restoring privileges: {str(e)}")
            return False
    
    @staticmethod
    def get_privilege_status() -> dict:
        """
        Get current privilege status.
        
        Returns:
            Dictionary containing privilege information
        """
        try:
            uid, gid = PrivilegeManager.get_current_privileges()
            username = pwd.getpwuid(uid).pw_name
            groupname = grp.getgrgid(gid).gr_name
            
            return {
                'is_root': PrivilegeManager.is_running_as_root(),
                'uid': uid,
                'gid': gid,
                'username': username,
                'groupname': groupname
            }
        except Exception as e:
            logger.error(f"Error getting privilege status: {str(e)}")
            return {
                'is_root': PrivilegeManager.is_running_as_root(),
                'error': str(e)
            } 