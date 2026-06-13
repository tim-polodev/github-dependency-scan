import React, { useEffect } from 'react';
import './Notification.css';

function Notification({ message, type = 'info' }) {
  useEffect(() => {
    const timer = setTimeout(() => {
      // Auto-dismiss is handled by parent
    }, 5000);

    return () => clearTimeout(timer);
  }, []);

  return (
    <div className={`notification notification-${type}`}>
      <span className="notification-icon">
        {type === 'success' && '✓'}
        {type === 'error' && '✕'}
        {type === 'warning' && '⚠'}
        {type === 'info' && 'ℹ'}
      </span>
      <span className="notification-message">{message}</span>
    </div>
  );
}

export default Notification;
