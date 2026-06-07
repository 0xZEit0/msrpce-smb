use std::io::{Read, Write};

use crate::{FileId, Result, Smb2Transport};

pub struct SmbNamedPipe<T> {
    transport: Smb2Transport<T>,
    tree_id: u32,
    file_id: FileId,
    read_buffer: Vec<u8>,
    pending_write: Vec<u8>,
}

impl<T> SmbNamedPipe<T> {
    pub fn new(transport: Smb2Transport<T>, tree_id: u32, file_id: FileId) -> Self {
        Self {
            transport,
            tree_id,
            file_id,
            read_buffer: Vec::new(),
            pending_write: Vec::new(),
        }
    }

    pub fn transport(&self) -> &Smb2Transport<T> {
        &self.transport
    }

    pub fn transport_mut(&mut self) -> &mut Smb2Transport<T> {
        &mut self.transport
    }

    pub fn tree_id(&self) -> u32 {
        self.tree_id
    }

    pub fn file_id(&self) -> FileId {
        self.file_id
    }

    pub fn into_transport(self) -> Smb2Transport<T> {
        self.transport
    }

    /// Close only the named-pipe handle.
    ///
    /// This consumes the pipe because the handle is no longer usable. The SMB
    /// session and tree remain open in the consumed transport.
    pub fn close(mut self) -> Result<()>
    where
        T: Read + Write,
    {
        self.transport.close_pipe(self.tree_id, self.file_id)
    }

    /// Close the pipe, disconnect the IPC$ tree, and log off the SMB session.
    ///
    /// The underlying transport is returned after a successful shutdown so the
    /// caller can recover the wrapped stream if needed.
    pub fn shutdown(mut self) -> Result<Smb2Transport<T>>
    where
        T: Read + Write,
    {
        self.transport.close_pipe(self.tree_id, self.file_id)?;
        self.transport.tree_disconnect(self.tree_id)?;
        self.transport.logoff()?;
        Ok(self.transport)
    }
}

impl<T: Read + Write> msrpce_dcerpc::NamedPipe for SmbNamedPipe<T> {
    fn read_exact(&mut self, buffer: &mut [u8]) -> msrpce_dcerpc::Result<()> {
        let mut filled = 0;
        while filled < buffer.len() {
            if self.read_buffer.is_empty() {
                let remaining = buffer.len() - filled;
                let read_len = remaining.try_into().unwrap_or(u32::MAX);
                self.read_buffer = if self.pending_write.is_empty() {
                    self.transport
                        .read_pipe(self.tree_id, self.file_id, read_len)
                        .map_err(|err| {
                            msrpce_dcerpc::Error::Transport(format!(
                                "SMB named pipe read failed: {err}"
                            ))
                        })?
                } else {
                    let input = std::mem::take(&mut self.pending_write);
                    self.transport
                        .transceive_pipe(self.tree_id, self.file_id, &input, 4280)
                        .map_err(|err| {
                            msrpce_dcerpc::Error::Transport(format!(
                                "SMB named pipe transceive failed: {err}"
                            ))
                        })?
                };

                if self.read_buffer.is_empty() {
                    return Err(msrpce_dcerpc::Error::Transport(
                        "SMB named pipe returned no data".to_string(),
                    ));
                }
            }

            let take = (buffer.len() - filled).min(self.read_buffer.len());
            buffer[filled..filled + take].copy_from_slice(&self.read_buffer[..take]);
            self.read_buffer.drain(..take);
            filled += take;
        }

        Ok(())
    }

    fn write_all(&mut self, bytes: &[u8]) -> msrpce_dcerpc::Result<()> {
        if bytes.is_empty() {
            return Ok(());
        }

        self.pending_write.extend_from_slice(bytes);
        Ok(())
    }
}
