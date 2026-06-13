import React, { useState, useEffect } from 'react';
import { BrowserRouter as Router, Routes, Route, Link } from 'react-router-dom';
import './App.css';

// Pages
import Dashboard from './pages/Dashboard';
import Scans from './pages/Scans';
import Vulnerabilities from './pages/Vulnerabilities';
import Remediation from './pages/Remediation';
import Trends from './pages/Trends';

// Components
import Header from './components/Header';
import Sidebar from './components/Sidebar';
import Notification from './components/Notification';

function App() {
  const [notification, setNotification] = useState(null);

  const showNotification = (message, type = 'info', duration = 5000) => {
    setNotification({ message, type, id: Date.now() });
    if (duration) {
      setTimeout(() => setNotification(null), duration);
    }
  };

  return (
    <Router>
      <div className="app">
        <Header />
        <div className="app-container">
          <Sidebar />
          <main className="app-content">
            <Routes>
              <Route path="/" element={<Dashboard showNotification={showNotification} />} />
              <Route path="/scans" element={<Scans showNotification={showNotification} />} />
              <Route path="/vulnerabilities" element={<Vulnerabilities showNotification={showNotification} />} />
              <Route path="/remediation" element={<Remediation showNotification={showNotification} />} />
              <Route path="/trends" element={<Trends showNotification={showNotification} />} />
            </Routes>
          </main>
        </div>
        {notification && <Notification message={notification.message} type={notification.type} />}
      </div>
    </Router>
  );
}

export default App;
