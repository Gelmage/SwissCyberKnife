import ipaddress
import re
import os
from typing import Optional, List, Union
import logging

logger = logging.getLogger('SecurityValidator')

class SecurityException(Exception):
    """Custom exception for security validation failures"""
    pass

class SecurityValidator:
    """Security validation utilities for network security parameters"""
    
    # Safe character patterns for different parameter types
    SAFE_INTERFACE_PATTERN = r'^[a-zA-Z0-9]+$'
    SAFE_PORT_PATTERN = r'^\d{1,5}$'
    SAFE_COMMAND_PATTERN = r'^[a-zA-Z0-9\s\.\,\;\:\-\_\+\=\@\#\$\^\*\(\)\{\}\[\]\"\'\`]+$'
    SAFE_FILE_PATH_PATTERN = r'^[a-zA-Z0-9\/\.\-\_]+$'
    
    @staticmethod
    def validate_ip_address(ip: str) -> str:
        """
        Validate and sanitize an IP address.
        
        Args:
            ip: IP address to validate
            
        Returns:
            Sanitized IP address string
            
        Raises:
            SecurityException: If IP address is invalid
        """
        try:
            return str(ipaddress.ip_address(ip))
        except ValueError as e:
            raise SecurityException(f"Invalid IP address: {str(e)}")
    
    @staticmethod
    def validate_ip_range(ip_range: str) -> str:
        """
        Validate and sanitize an IP range (CIDR notation).
        
        Args:
            ip_range: IP range in CIDR notation
            
        Returns:
            Sanitized IP range string
            
        Raises:
            SecurityException: If IP range is invalid
        """
        try:
            return str(ipaddress.ip_network(ip_range, strict=False))
        except ValueError as e:
            raise SecurityException(f"Invalid IP range: {str(e)}")
    
    @staticmethod
    def validate_interface(interface: str) -> str:
        """
        Validate and sanitize a network interface name.
        
        Args:
            interface: Interface name to validate
            
        Returns:
            Sanitized interface name
            
        Raises:
            SecurityException: If interface name is invalid
        """
        if not re.match(SecurityValidator.SAFE_INTERFACE_PATTERN, interface):
            raise SecurityException("Invalid interface name: contains unsafe characters")
        return interface
    
    @staticmethod
    def validate_port(port: Union[str, int]) -> int:
        """
        Validate and sanitize a port number.
        
        Args:
            port: Port number to validate
            
        Returns:
            Sanitized port number as integer
            
        Raises:
            SecurityException: If port number is invalid
        """
        try:
            port_num = int(port)
            if not 0 <= port_num <= 65535:
                raise SecurityException("Port number must be between 0 and 65535")
            return port_num
        except ValueError:
            raise SecurityException("Invalid port number")
    
    @staticmethod
    def validate_command(command: str) -> str:
        """
        Validate and sanitize a command string.
        
        Args:
            command: Command string to validate
            
        Returns:
            Sanitized command string
            
        Raises:
            SecurityException: If command contains unsafe characters
        """
        if not re.match(SecurityValidator.SAFE_COMMAND_PATTERN, command):
            raise SecurityException("Command contains potentially unsafe characters")
        return command
    
    @staticmethod
    def validate_file_path(path: str) -> str:
        """
        Validate and sanitize a file path.
        
        Args:
            path: File path to validate
            
        Returns:
            Sanitized file path
            
        Raises:
            SecurityException: If file path is invalid
        """
        if not re.match(SecurityValidator.SAFE_FILE_PATH_PATTERN, path):
            raise SecurityException("File path contains potentially unsafe characters")
        return path
    
    @staticmethod
    def validate_command_args(args: List[str]) -> List[str]:
        """
        Validate a list of command arguments.
        
        Args:
            args: List of command arguments to validate
            
        Returns:
            Sanitized list of command arguments
            
        Raises:
            SecurityException: If any argument is invalid
        """
        validated_args = []
        for arg in args:
            # Skip validation for known safe arguments
            if arg in ['-iface', '-eval', '-caplet', '-version']:
                validated_args.append(arg)
                continue
                
            # Validate IP addresses
            try:
                validated_args.append(SecurityValidator.validate_ip_address(arg))
                continue
            except SecurityException:
                pass
                
            # Validate interface names
            try:
                validated_args.append(SecurityValidator.validate_interface(arg))
                continue
            except SecurityException:
                pass
                
            # Validate ports
            try:
                validated_args.append(str(SecurityValidator.validate_port(arg)))
                continue
            except SecurityException:
                pass
                
            # Validate file paths
            try:
                validated_args.append(SecurityValidator.validate_file_path(arg))
                continue
            except SecurityException:
                pass
                
            # If no specific validation matches, validate as command
            validated_args.append(SecurityValidator.validate_command(arg))
            
        return validated_args
    
    @staticmethod
    def build_command_args(base_command: str, *args) -> List[str]:
        """
        Build a secure command argument list from a base command and arguments.
        
        Args:
            base_command: Base command to execute
            *args: Variable length argument list to validate and append
            
        Returns:
            List of validated command arguments
            
        Raises:
            SecurityException: If any argument is invalid
        """
        command_args = [base_command]
        command_args.extend(SecurityValidator.validate_command_args(list(args)))
        return command_args 