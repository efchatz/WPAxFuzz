from datetime import datetime
from pathlib import Path
from uuid import uuid4


class LogFiles:
    def __init__(self):
        # Sessions created in the same second must never share log files.
        timestamp = datetime.now().strftime("%d-%m-%y__%H-%M-%S")
        session_id = f"{timestamp}_{uuid4().hex}"
        self.folder_name_mngmt = "fuzz_mngmt_frames"
        self.folder_name_ctrl = "fuzz_ctrl_frames"
        self.folder_name_data = "fuzz_data_frames"

        root = Path("Logs")
        management = root / self.folder_name_mngmt
        control = root / self.folder_name_ctrl
        data = root / self.folder_name_data
        for directory in (management, control, data):
            directory.mkdir(parents=True, exist_ok=True)

        self.folder_path_mngmt = management.as_posix()
        self.folder_path_ctrl = control.as_posix()
        self.folder_path_data = data.as_posix()
        self.is_alive_path_mngmt = (management / f"Aliveness_check_{session_id}").as_posix()
        self.is_alive_path_ctrl = (control / f"Aliveness_check_{session_id}").as_posix()
        self.is_alive_path_data = (data / f"Aliveness_check_{session_id}").as_posix()
        self.frames_till_disr_mngmt = (management / f"frames_till_disr_{session_id}").as_posix()
        self.frames_till_disr_ctrl = (control / f"frames_till_disr_{session_id}").as_posix()
        self.frames_till_disr_data = (data / f"frames_till_disr_{session_id}").as_posix()

    def logging_conn_loss(self, reason, write_to):
        timestamp = datetime.now().strftime("%H:%M:%S")
        with open(write_to, "a") as log:
            log.write(f"{timestamp}: {reason}")
